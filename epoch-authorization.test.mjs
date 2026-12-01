import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { G1, gtEqual, mul } from './crypto.mjs';
import { redeemVerify } from './proofs.mjs';
import {
  acceptPreToken, createPublicDeployment, createVerifier, expand, keygenUser,
  policyFor, readAuthorizationUpdate, setup, startRedemption, verifyOpen,
} from './protocol.mjs';
import { randomizeRepresentative } from './sps-eq.mjs';
import { createSqliteStore } from './storage.mjs';
import { wire } from './wire.mjs';

const signed = { signedAuthorization: true };

function rerandomizeAuthorization(publicKey, epoch, signature, tau) {
  const message = [...publicKey, mul(G1, BigInt(epoch))];
  return randomizeRepresentative(message, signature, tau).signature;
}

test('signed epoch authorization binds the user and epoch and preserves spending and opening', () => {
  const directory = mkdtempSync(join(tmpdir(), 'da2one-signed-authorization-'));
  const path = join(directory, 'signed.sqlite');
  let issuerStore;
  let verifierStore;
  try {
    issuerStore = createSqliteStore(path, signed);
    verifierStore = createSqliteStore(path, signed);
    const deployment = setup({ storage: issuerStore, ...signed });
    const { issuer, issuerPublic, opener, openerPublic, openingCrs, authorizationCrs, epochAuthorizationKey } = deployment;
    assert.equal(epochAuthorizationKey.length, 4);
    const publicConfig = wire.publicContext.decode(wire.publicContext.encode({
      issuerPublic, openerPublic, openingCrs, authorizationCrs, epochAuthorizationKey,
    }));
    const verifierDeployment = createPublicDeployment(publicConfig, verifierStore);
    const verifier = createVerifier(verifierDeployment);
    const spentTag = Buffer.from('signed-spent');
    const freshTag = Buffer.from('signed-fresh');
    const policy = policyFor(spentTag, freshTag);

    function redeem(expanded, tag, epoch) {
      const client = startRedemption(deployment, expanded, tag, policy, epoch);
      const received = wire.signedRedeemFirst.decode(wire.signedRedeemFirst.encode(client.first));
      const session = verifier.begin(received);
      const response = client.respond(session.nonce);
      assert.ok(response);
      return session.finish(wire.redeemResponse.decode(wire.redeemResponse.encode(response)));
    }

    issuer.advanceEpoch(1);
    issuer.publishPolicy(policy);
    const alice = keygenUser();
    const bob = keygenUser();
    const alicePre = acceptPreToken(issuerPublic, alice, issuer.issue(alice.publicKey, alice.proof));
    const bobPre = acceptPreToken(issuerPublic, bob, issuer.issue(bob.publicKey, bob.proof));
    issuer.advanceEpoch(2);
    const initial = issuer.publishAuth();
    assert.equal(initial.entries.size, 2);
    assert.deepEqual(wire.signedEpochHeader.decode(wire.signedEpochHeader.encode(initial)), { epoch: 2, epochKey: null });
    assert.equal(wire.signedEpochHeader.encode(initial).length, 8);
    const oldBobAuthorization = readAuthorizationUpdate(deployment, bob.publicKey, 2);
    assert.equal(wire.signedBoardEntry.encode({ index: Buffer.alloc(32), update: oldBobAuthorization }).length, 224);

    const aliceSpent = expand(deployment, alicePre, spentTag, 2);
    const aliceUnused = expand(deployment, alicePre, freshTag, 2);
    const { token } = aliceSpent;
    const signedBytes = wire.signedToken.encode(token);
    assert.equal(signedBytes.length, wire.token.encode({ ...token, update: G1 }).length + 144);
    assert.deepEqual(wire.signedToken.encode(wire.signedToken.decode(signedBytes)), signedBytes);
    const initialRecord = redeem(aliceSpent, spentTag, 2);
    assert.ok(initialRecord);

    issuer.control(alice.publicKey, Infinity);
    issuer.advanceEpoch(3);
    assert.equal(issuer.publishAuth().entries.size, 1);
    assert.throws(() => expand(deployment, alicePre, freshTag, 3), /no valid authorization update/);
    assert.throws(() => redeem(aliceUnused, freshTag, 2), /stale epoch or policy/);

    function rejectsAuthorization(expanded) {
      const client = startRedemption(deployment, expanded, freshTag, policy, 3);
      const context = { ...initialRecord.context, epoch: 3, tag: freshTag, token: expanded.token };
      const nonce = Buffer.alloc(16, 1);
      assert.equal(redeemVerify(context, client.first.commitment, nonce, client.respond(nonce)), true);
      const received = wire.signedRedeemFirst.decode(wire.signedRedeemFirst.encode(client.first));
      assert.throws(() => verifier.begin(received), /same-key authorization check failed/);
    }

    const bobFresh = expand(deployment, bobPre, freshTag, 3);
    // Re-randomize the old certificate to the fresh token's representative.
    const oldUpdate = rerandomizeAuthorization(bob.publicKey, 2, oldBobAuthorization, bobFresh.tau);
    const oldCertificate = { ...bobFresh, token: { ...bobFresh.token, update: oldUpdate } };
    rejectsAuthorization(oldCertificate);

    const currentBobAuthorization = readAuthorizationUpdate(deployment, bob.publicKey, 3);
    const borrowedUpdate = rerandomizeAuthorization(bob.publicKey, 3, currentBobAuthorization, aliceUnused.tau);
    const borrowedCertificate = { ...aliceUnused, token: { ...aliceUnused.token, update: borrowedUpdate } };
    rejectsAuthorization(borrowedCertificate);
    assert.ok(redeem(bobFresh, freshTag, 3));

    issuer.control(alice.publicKey, 4);
    issuer.advanceEpoch(4);
    assert.equal(issuer.publishAuth().entries.size, 2);
    const restoredSpent = expand(deployment, alicePre, spentTag, 4);
    assert.equal(gtEqual(restoredSpent.token.serial, aliceSpent.token.serial), true);
    assert.throws(() => redeem(restoredSpent, spentTag, 4), /tag already spent/);
    assert.ok(redeem(expand(deployment, alicePre, freshTag, 4), freshTag, 4));
    assert.equal(verifierStore.counts().spent, 3);

    const saved = verifierStore.lookupRecord(spentTag, aliceSpent.token.serial);
    assert.ok(saved);
    const record = wire.signedRecord.decode(saved, publicConfig);
    assert.equal(record.context.epoch, 2);
    const evidence = opener.open(record);
    assert.equal(verifyOpen(verifierDeployment, record, alice.publicKey, evidence.proof), true);
    assert.equal(verifyOpen(verifierDeployment, record, bob.publicKey, evidence.proof), false);
  } finally {
    verifierStore?.close();
    issuerStore?.close();
    for (const name of readdirSync(directory)) unlinkSync(join(directory, name));
    rmdirSync(directory);
  }
});
