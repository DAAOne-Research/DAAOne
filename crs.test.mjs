import assert from 'node:assert/strict';
import test from 'node:test';
import { G1, G2, ORDER, g1ToBytes, hashToG1, mod, mul } from './crypto.mjs';
import { PExt, PGen, PPrv, PSim, PTGen, PVer } from './crs.mjs';
import { EPOCH_WASM_ENABLED, reconstructBitCommitments, reconstructLegacyBitCommitments } from './epoch-wasm.mjs';
import { wire } from './wire.mjs';

test('WebAssembly reconstructs the original compressed G1 commitments', { skip: !EPOCH_WASM_ENABLED }, () => {
  const key = mul(G1, 7n);
  const zero = mul(G1, 0n);
  const ciphertexts = [[G1, zero], [key, G1], [key, key.negate()]];
  const bitCommitments = ciphertexts.map(([, right]) => right);
  const bitResponses = [[0n, 0n, 0n], [1n, ORDER - 1n, 1n], [ORDER - 1n, 2n, 0n]];
  const challenge = 1n;
  const reconstruct = (base, target, c, z) =>
    Uint8Array.from(g1ToBytes(mul(base, z).subtract(mul(target, c))));
  const expected = ciphertexts.map(([left, right], index) => {
    const [c0, z0, z1] = bitResponses[index];
    const c1 = mod(challenge - c0);
    return [
      [reconstruct(G1, left, c0, z0), reconstruct(key, right, c0, z0)],
      [reconstruct(G1, left, c1, z1), reconstruct(key, right.subtract(G1), c1, z1)],
    ];
  });
  assert.deepEqual(reconstructLegacyBitCommitments(key, ciphertexts, bitResponses, challenge), expected);
  assert.deepEqual(reconstructBitCommitments(key, bitCommitments, bitResponses, challenge),
    expected.map((branches) => branches.map(([, right]) => right)));
});

test('authorization CRS proves, simulates and extracts both tagged relations', () => {
  const { crs, trapdoor } = PTGen('authorization');
  const witnesses = [83n, 171n, 415n];
  const signingKey = witnesses.map((witness) => mul(G2, witness));
  const signStatement = ['sign-key', signingKey];
  const keyProof = PPrv(crs, signStatement, witnesses);
  assert.equal(PVer(crs, signStatement, keyProof), true);
  assert.deepEqual(PExt(crs, trapdoor, signStatement, keyProof), witnesses);
  assert.equal(PVer(crs, signStatement, PSim(crs, trapdoor, signStatement)), true);

  const epochWitness = 17n;
  const epochKey = mul(G2, epochWitness);
  const issuerPublic = { signingKey, keyProof };
  const epochStatement = ['auth-key', [issuerPublic, 2, epochKey]];
  const epochProof = PPrv(crs, epochStatement, epochWitness);
  assert.equal(PVer(crs, epochStatement, epochProof), true);
  assert.equal(PExt(crs, trapdoor, epochStatement, epochProof), epochWitness);
  assert.equal(PVer(crs, epochStatement, PSim(crs, trapdoor, epochStatement)), true);
  assert.equal(PVer(crs, ['auth-key', [issuerPublic, 3, epochKey]], epochProof), false);
  assert.equal(PVer(PGen('authorization'), epochStatement, epochProof), false);
  assert.equal(PVer(crs, signStatement, epochProof), false);
  assert.equal(PExt(crs, PTGen('authorization').trapdoor, epochStatement, epochProof), null);
  assert.equal(PVer(crs, epochStatement, { ...epochProof, challenge: mod(epochProof.challenge + 1n) }), false);
  assert.throws(() => PPrv(crs, epochStatement, epochWitness + 1n), /Invalid CRS proof/);
});

test('chunked epoch proof survives the wire and binds the ciphertexts to the full statement', () => {
  const { crs, trapdoor } = PTGen('authorization', { scheme: 'chunked' });
  const issuerPublic = { signingKey: [79n, 223n, 449n].map((secret) => mul(G2, secret)) };
  // Exercise the most significant chunk, a run of zero bits and maximum-valued chunks.
  const witness = ORDER - 2n;
  const epoch = 13;
  const epochKey = mul(G2, witness);
  const statement = ['auth-key', [issuerPublic, epoch, epochKey]];
  const epochProof = PPrv(crs, statement, witness);
  assert.equal(epochProof.ciphertexts.length, 16);
  const received = wire.epochHeader.decode(wire.epochHeader.encode({ epoch, epochKey, epochProof }));
  const pinned = wire.publicContext.decode(wire.publicContext.encode({ issuerPublic, authorizationCrs: crs }));
  const receivedStatement = ['auth-key', [pinned.issuerPublic, received.epoch, received.epochKey]];
  assert.equal(PVer(pinned.authorizationCrs, receivedStatement, received.epochProof), true);
  assert.equal(PExt(pinned.authorizationCrs, trapdoor, receivedStatement, received.epochProof), witness);

  const simulated = PSim(crs, trapdoor, statement);
  assert.equal(PVer(crs, statement, simulated), true);
  assert.equal(PExt(crs, trapdoor, statement, simulated), null);

  const otherIssuer = { signingKey: [89n, 223n, 449n].map((secret) => mul(G2, secret)) };
  assert.equal(PVer(crs, ['auth-key', [otherIssuer, epoch, epochKey]], epochProof), false);
  assert.equal(PVer(crs, ['auth-key', [issuerPublic, epoch + 1, epochKey]], epochProof), false);
  assert.equal(PVer(crs, ['auth-key', [issuerPublic, epoch, epochKey.add(G2)]], epochProof), false);

  const ciphertexts = epochProof.ciphertexts.map(([left, right], index) =>
    [left, index === 7 ? right.add(G1) : right]);
  assert.equal(PVer(crs, statement, { ...epochProof, ciphertexts }), false);
  assert.equal(PExt(crs, trapdoor, statement, { ...epochProof, ciphertexts }), null);

  const bitCommitments = epochProof.bitCommitments.map((point, index) =>
    index === 31 ? point.add(G1) : point);
  assert.equal(PVer(crs, statement, { ...epochProof, bitCommitments }), false);
});

test('an existing epoch proof is still valid under a legacy CRS without a scheme', () => {
  const { crs, trapdoor } = PTGen('authorization', { scheme: 'bit' });
  const issuerPublic = { signingKey: [23n, 29n, 31n].map((secret) => mul(G2, secret)) };
  const witness = 187n;
  const statement = ['auth-key', [issuerPublic, 7, mul(G2, witness)]];
  const proof = PPrv(crs, statement, witness);
  assert.equal(Object.hasOwn(crs, 'scheme'), false);
  assert.equal(proof.ciphertexts[0].length, ORDER.toString(2).length);
  const decoded = wire.publicContext.decode(wire.publicContext.encode(crs));
  assert.equal(PVer(decoded, statement, proof), true);
  assert.equal(PExt(decoded, trapdoor, statement, proof), witness);
  assert.equal(PVer({ ...decoded, scheme: 'chunked' }, statement, proof), false);
});

test('opening CRS authenticates the exact record and recoverable scalar', () => {
  const { crs, trapdoor } = PTGen('opening');
  const openerSecret = 41n;
  const openerPublic = [mul(G1, openerSecret), mul(G1, 59n)];
  const issuerPublic = { signingKey: [7n, 11n, 13n].map((witness) => mul(G2, witness)) };
  const publicPoint = mul(G1, 89n);
  const userKey = [G1, publicPoint, hashToG1(publicPoint)];
  const c1 = mul(G1, 113n);
  const c2 = publicPoint.add(mul(c1, openerSecret));
  const record = { context: { token: { c1, c2 } }, nonce: Buffer.alloc(16) };
  const statement = ['opening', [issuerPublic, openerPublic, record, userKey]];
  const proof = PPrv(crs, statement, openerSecret);
  assert.equal(PVer(crs, statement, proof), true);
  assert.equal(PExt(crs, trapdoor, statement, proof), openerSecret);
  const alteredRecord = { ...record, nonce: Buffer.alloc(16, 1) };
  assert.equal(PVer(crs, ['opening', [issuerPublic, openerPublic, alteredRecord, userKey]], proof), false);

  const wrongPoint = mul(G1, 103n);
  const wrongKey = [G1, wrongPoint, hashToG1(wrongPoint)];
  const falseStatement = ['opening', [issuerPublic, openerPublic, record, wrongKey]];
  assert.equal(PVer(crs, falseStatement, proof), false);
  assert.equal(PVer(crs, falseStatement, PSim(crs, trapdoor, falseStatement)), true);
  assert.equal(PExt(crs, trapdoor, falseStatement, PSim(crs, trapdoor, falseStatement)), null);
});

test('baseline uses its own two-dimensional relation', () => {
  const { crs, trapdoor } = PTGen('baseline-authorization');
  const witnesses = [61n, 97n];
  const statement = ['sign-key', witnesses.map((witness) => mul(G2, witness))];
  const proof = PPrv(crs, statement, witnesses);
  assert.equal(PVer(crs, statement, proof), true);
  assert.deepEqual(PExt(crs, trapdoor, statement, proof), witnesses);
  assert.equal(PVer(PGen('authorization'), statement, proof), false);
});
