import assert from 'node:assert/strict';
import { test } from 'node:test';
import { keygenBaselineUser } from './baseline.mjs';
import { gtEqual } from './crypto.mjs';
import { createGvrfControlBaseline } from './gvrf-control-baseline.mjs';
import { createSqliteStore } from './storage.mjs';
import { wire } from './wire.mjs';

test('GVRF rotation reissues only to eligible users and keeps spent tags spent across epochs', () => {
  const storage = createSqliteStore();
  try {
    const users = Array.from({ length: 2 }, keygenBaselineUser);
    const alice = 0;
    const bob = 1;
    const spentTag = Buffer.from('spent');
    const unusedTag = Buffer.from('unused');
    const baseline = createGvrfControlBaseline({ users, tags: [spentTag, unusedTag], verifierCount: 2, storage });
    const alicePre = baseline.preToken(alice);
    const bobPre = baseline.preToken(bob);
    const previouslySpent = baseline.expand(alicePre, spentTag);
    const oldAliceToken = baseline.expand(alicePre, unusedTag);
    const oldBobToken = baseline.expand(bobPre, unusedTag);
    assert.equal(baseline.redeem(0, spentTag, previouslySpent), true);

    const suspension = baseline.rotate([[alice, false]]);
    assert.equal(suspension.counts.invalidated_pre_tokens, 2);
    assert.equal(suspension.counts.clients_contacting_issuer, 1);
    assert.equal(baseline.preToken(alice), null);
    const aliceRequest = wire.baselineIssueRequest.encode(users[alice].publicKey);
    assert.throws(() => baseline.issueFor(alice, aliceRequest), /suspended/);
    assert.throws(() => baseline.issueFor(bob, aliceRequest), /registered caller/);
    for (let verifier = 0; verifier < 2; verifier += 1) {
      assert.equal(baseline.redeem(verifier, unusedTag, oldAliceToken), false);
      assert.equal(baseline.redeem(verifier, unusedTag, oldBobToken), false);
    }
    assert.throws(() => baseline.expand(bobPre, unusedTag), /pre-token/);
    assert.equal(baseline.redeem(1, unusedTag, baseline.expand(baseline.preToken(bob), unusedTag)), true);
    assert.throws(() => baseline.rotate([[alice, true], [alice, false]]), /one boolean/);
    assert.equal(baseline.epoch, 2);

    const restoration = baseline.rotate([[alice, true]]);
    assert.equal(restoration.counts.newly_restored, 1);
    assert.equal(restoration.counts.reissued, 2);
    assert.equal(restoration.bytes.reissue_requests, 2 * aliceRequest.length);
    const fresh = baseline.preToken(alice);
    const rederived = baseline.expand(fresh, spentTag);
    assert.equal(gtEqual(rederived.serial, previouslySpent.serial), true);
    assert.equal(baseline.redeem(1, spentTag, rederived), false);
    assert.equal(baseline.redeem(1, unusedTag, baseline.expand(fresh, unusedTag)), true);
    assert.equal(storage.counts().spent, 3);
  } finally {
    storage.close();
  }
});

test('GVRF on-demand rotation cuts off old keys and issues once per returning client and epoch', () => {
  const storage = createSqliteStore();
  try {
    const users = Array.from({ length: 3 }, keygenBaselineUser);
    const spentTag = Buffer.from('lazy-spent');
    const freshTag = Buffer.from('lazy-fresh');
    const recoveryTag = Buffer.from('lazy-recovery');
    const baseline = createGvrfControlBaseline({
      users, tags: [spentTag, freshTag, recoveryTag], verifierCount: 2, storage,
      reissueMode: 'on-demand', cutoffAtStart: true,
    });
    assert.equal(baseline.initial.counts.issued, 3);
    const aliceOriginal = baseline.preToken(0);
    const bobOriginal = baseline.preToken(1);
    const spent = baseline.expand(aliceOriginal, spentTag);
    const oldAlice = baseline.expand(aliceOriginal, freshTag);
    const oldBob = baseline.expand(bobOriginal, freshTag);
    assert.equal(baseline.redeem(0, spentTag, spent), true);

    const suspension = baseline.rotate([[0, false]]);
    assert.equal(suspension.epoch, 2);
    assert.equal(suspension.counts.eligible, 2);
    assert.equal(suspension.counts.suspended, 1);
    assert.equal(suspension.counts.issued, 0);
    assert.equal(suspension.counts.reissued, 0);
    assert.equal(suspension.counts.clients_contacting_issuer, 0);
    assert.equal(suspension.counts.invalidated_pre_tokens, 3);
    assert.equal(suspension.bytes.reissue_requests, 0);
    assert.equal(suspension.bytes.reissue_replies, 0);
    assert(suspension.cutoff_since_start_ms >= 0);
    assert(suspension.cutoff_since_start_ms < suspension.timing_ms.all_verifiers_proof_checked_since_start);
    assert.equal(storage.current().epoch, 2);
    assert.equal(baseline.preToken(0), null);
    assert.equal(baseline.preToken(1), null);
    assert.equal(baseline.preToken(2), null);
    assert.throws(() => baseline.acquirePreToken(0), /suspended/);
    const aliceRequest = wire.baselineIssueRequest.encode(users[0].publicKey);
    assert.throws(() => baseline.issueFor(0, aliceRequest), /suspended/);
    assert.throws(() => baseline.issueFor(1, aliceRequest), /registered caller/);
    for (const verifier of [0, 1]) {
      assert.equal(baseline.redeem(verifier, freshTag, oldAlice), false);
      assert.equal(baseline.redeem(verifier, freshTag, oldBob), false);
    }
    assert.throws(() => baseline.expand(bobOriginal, freshTag), /pre-token/);

    const acquired = baseline.acquirePreToken(1);
    assert.equal(acquired.acquired, true);
    assert.equal(acquired.epoch, 2);
    assert.equal(acquired.preToken, baseline.preToken(1));
    assert.equal(acquired.preToken.secret, bobOriginal.secret);
    assert.equal(acquired.bytes.issuer_context_to_client, suspension.bytes.issuer_context);
    assert.equal(acquired.bytes.reissue_request, 96);
    assert.equal(acquired.bytes.reissue_reply, 192);
    assert(Object.values(acquired.timing_ms).every(ms => Number.isFinite(ms) && ms >= 0));
    assert(acquired.timing_ms.issuer_key_verify > 0);
    assert(acquired.elapsed_ms >= Object.values(acquired.timing_ms).reduce((total, ms) => total + ms, 0));
    const cached = baseline.acquirePreToken(1);
    assert.equal(cached.acquired, false);
    assert.equal(cached.preToken, acquired.preToken);
    assert(Object.values(cached.bytes).every(size => size === 0));
    assert(Object.values(cached.timing_ms).every(ms => ms === 0));
    assert.equal(baseline.preToken(2), null);
    assert.equal(baseline.redeem(1, freshTag, baseline.expand(acquired.preToken, freshTag)), true);

    const restoration = baseline.rotate([[0, true]]);
    assert.equal(restoration.counts.newly_restored, 1);
    assert.equal(restoration.counts.eligible, 3);
    assert.equal(restoration.counts.issued, 0);
    assert.equal(restoration.counts.invalidated_pre_tokens, 1);
    const restored = baseline.acquirePreToken(0);
    assert.equal(restored.acquired, true);
    assert.equal(restored.epoch, 3);
    assert.equal(restored.preToken.secret, aliceOriginal.secret);
    assert.notEqual(restored.preToken, aliceOriginal);
    const rederived = baseline.expand(restored.preToken, spentTag);
    assert(gtEqual(rederived.serial, spent.serial));
    assert.equal(baseline.redeem(1, spentTag, rederived), false);
    assert.equal(baseline.redeem(1, recoveryTag, baseline.expand(restored.preToken, recoveryTag)), true);
    assert.equal(baseline.preToken(1), null);
    assert.equal(storage.counts().spent, 3);
  } finally {
    storage.close();
  }
});
