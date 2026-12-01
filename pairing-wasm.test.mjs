import assert from 'node:assert/strict';
import test from 'node:test';
import { loadMclWasm } from './mcl-wasm-context.mjs';
import { loadPairingWasm } from './pairing-wasm.mjs';

test('validated wire points keep immutable coordinates and their canonical encoding', {
  skip: process.env.DA2ONE_ALGEBRA_TEST === '1' || process.env.DA2ONE_PAIRING_WASM !== '1' ||
    process.env.DA2ONE_POINT_WASM === '0',
}, async () => {
  const { G1, G2, g1FromBytes, g1ToBytes, g2FromBytes, g2ToBytes, pair, gtToBytes } = await import('./crypto.mjs');
  const g1 = G1.multiply(37n);
  const g2 = G2.multiply(47n).negate();
  const before = gtToBytes(pair(g1, g2));
  const encoded1 = g1ToBytes(g1);
  const encoded2 = g2ToBytes(g2);
  const received1 = g1FromBytes(encoded1);
  const received2 = g2FromBytes(encoded2);
  assert.ok(received1.equals(g1) && received2.equals(g2));
  assert.throws(() => { received1.toAffine().x = 0n; }, TypeError);
  assert.throws(() => { received2.X.c0 = 0n; }, TypeError);
  assert.throws(() => { received2.Z.c0 = 0n; }, TypeError);
  assert.throws(() => { received2.toAffine().x = received2.Y; }, TypeError);
  encoded1.fill(0);
  encoded2.fill(0);
  g2ToBytes(received2).fill(0);
  assert.deepEqual(g1ToBytes(received1), g1ToBytes(g1));
  assert.deepEqual(g2ToBytes(received2), g2ToBytes(g2));
  assert.deepEqual(gtToBytes(pair(received1, received2)), before);
});

test('mcl-WASM preserves Noble pairing products and protocol GT encoding', {
  skip: process.env.DA2ONE_ALGEBRA_TEST === '1',
}, async () => {
  const { bls12_381: curve } = await import('@noble/curves/bls12-381.js');
  const wasm = loadPairingWasm(await loadMclWasm());
  const { Fp, Fp12 } = curve.fields;
  const G1 = curve.G1.Point.BASE;
  const G2 = curve.G2.Point.BASE;

  function check(pairs, isOne) {
    const expected = pairs.length
      ? curve.pairingBatch(pairs.map(([g1, g2]) => ({ g1, g2 })))
      : Fp12.ONE;
    const fp2 = [expected.c0, expected.c1].flatMap(({ c0, c1, c2 }) => [c0, c1, c2]);
    const bytes = Buffer.concat(fp2.flatMap(({ c0, c1 }) => [Fp.toBytes(c0), Fp.toBytes(c1)]));

    assert.deepEqual(wasm.pairProductBytes(pairs), bytes);
    assert.equal(wasm.pairProductIsOne(pairs), isOne);
    assert.equal(wasm.targetBytesInSubgroup(bytes), true);
  }

  check([], true);
  for (const [x, y] of [[2n, 3n], [7n, 11n], [89n, 233n]]) {
    const left = G1.multiply(x);
    const right = G2.multiply(y);
    const other = G1.multiply(y);
    check([[left, right]], false);
    check([[left, right], [other, right]], false);
    check([[left, right], [other, right], [left.add(other).negate(), right]], true);
  }
  for (const terms of [2, 3, 4, 5, 16, 17]) {
    let exponent = 0n;
    const prefix = Array.from({ length: terms - 1 }, (_, index) => {
      const left = BigInt(index + 2);
      const right = BigInt(index + 7);
      exponent += left * right;
      return [G1.multiply(left), G2.multiply(right)];
    });
    const cancellation = G1.multiply(exponent).negate();
    check([...prefix, [cancellation, G2]], true);
    check([...prefix, [cancellation.add(G1), G2]], false);
  }

  const zero = Buffer.alloc(576);
  const two = Buffer.from(zero);
  two[47] = 2;
  const changedPairing = wasm.pairProductBytes([[G1, G2]]);
  changedPairing[47] ^= 1;
  assert.equal(wasm.targetBytesInSubgroup(zero), false);
  assert.equal(wasm.targetBytesInSubgroup(two), false);
  assert.equal(wasm.targetBytesInSubgroup(changedPairing), false);
});

test('mcl-WASM G1 linear combinations preserve canonical compressed bytes', {
  skip: process.env.DA2ONE_ALGEBRA_TEST === '1',
}, async () => {
  const { bls12_381: curve } = await import('@noble/curves/bls12-381.js');
  const wasm = loadPairingWasm(await loadMclWasm());
  const { BASE, ZERO } = curve.G1.Point;
  const order = curve.fields.Fr.ORDER;
  const A = BASE.multiply(74671208591233715359n);
  const B = BASE.multiply(91013876389226321365n);
  const combinations = [
    [],
    [[ZERO, 19n]],
    [[A, 0n]],
    [[A, order - 1n]],
    [[A.negate(), 11n], [A, 11n]],
    [[A, 23n], [B, order - 91872583141999611521n]],
    [[A, 0n], [A, 11713933745816329591n], [B, 17n]],
  ];
  const expected = combinations.map((terms) => terms.reduce(
    (sum, [point, scalar]) => sum.add(point.multiplyUnsafe(scalar)), ZERO,
  ).toBytes(true));

  assert.deepEqual(wasm.compressG1LinearCombinations([]), []);
  assert.deepEqual(wasm.compressG1LinearCombinations(combinations), expected);
});

test('mcl-WASM G1 and G2 decoding preserves points and canonical encodings', {
  skip: process.env.DA2ONE_ALGEBRA_TEST === '1',
}, async () => {
  const { bls12_381: curve } = await import('@noble/curves/bls12-381.js');
  const wasm = loadPairingWasm(await loadMclWasm());
  const modulus = Buffer.from(curve.fields.Fp.ORDER.toString(16), 'hex');
  for (const [Point, decode] of [[curve.G1.Point, wasm.decodeG1], [curve.G2.Point, wasm.decodeG2]]) {
    const { BASE, ZERO } = Point;
    const point = BASE.multiplyUnsafe(74671208591233715359n);
    for (const original of [BASE, point, point.negate()]) {
      const bytes = original.toBytes(true);
      const { affine, native } = decode(bytes);
      assert.ok(Point.fromAffine(affine).equals(original));
      assert.deepEqual(native.serialize(), bytes);
    }

    const identity = Buffer.from(ZERO.toBytes(true));
    assert.equal(decode(identity).affine, null);
    const badInfinitySign = Buffer.from(identity);
    badInfinitySign[0] |= 0x20;
    const badInfinityPayload = Buffer.from(identity);
    badInfinityPayload[identity.length - 1] = 1;
    const badField = Buffer.alloc(identity.length);
    modulus.copy(badField);
    badField[0] |= 0x80;
    const outsideSubgroup = Buffer.alloc(identity.length);
    // G1 x=0 and G2 x=(2,0) have on-curve points outside the prime-order subgroup.
    outsideSubgroup[0] = 0x80;
    if (Point === curve.G2.Point) outsideSubgroup[identity.length - 1] = 2;

    for (const bytes of [Buffer.alloc(identity.length), badInfinitySign, badInfinityPayload, badField, outsideSubgroup]) {
      assert.throws(() => {
        const noble = Point.fromBytes(bytes);
        assert.deepEqual(Buffer.from(noble.toBytes(true)), bytes);
      });
      assert.throws(() => decode(bytes));
    }
    assert.throws(() => decode(identity.subarray(1)), /Expected exactly/);
  }
});
