import { createHash, randomBytes } from 'node:crypto';
import { loadMclWasm } from './mcl-wasm-context.mjs';
import { loadPairingWasm } from './pairing-wasm.mjs';

export const ORDER = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
export const BACKEND = process.env.DA2ONE_ALGEBRA_TEST === '1' ? 'algebra-test' : 'bls12-381';

export function mod(value) {
  const remainder = value % ORDER;
  return remainder < 0n ? remainder + ORDER : remainder;
}

export function invert(value) {
  const base = mod(value);
  if (base === 0n) throw new RangeError('Cannot invert zero');
  let exponent = ORDER - 2n;
  let result = 1n;
  let power = base;
  while (exponent > 0n) {
    if (exponent & 1n) result = mod(result * power);
    power = mod(power * power);
    exponent >>= 1n;
  }
  return result;
}

function integerFromBytes(bytes) {
  const hex = Buffer.from(bytes).toString('hex');
  return hex.length === 0 ? 0n : BigInt(`0x${hex}`);
}

function integerToBytes(value, length) {
  const hex = value.toString(16);
  if (value < 0n || hex.length > length * 2) throw new RangeError('Integer is out of range');
  return Buffer.from(hex.padStart(length * 2, '0'), 'hex');
}

function digest(...parts) {
  const hash = createHash('sha512');
  for (const part of parts) hash.update(part);
  return hash.digest();
}

export function scalarRandom(nonzero = true) {
  for (;;) {
    const value = integerFromBytes(randomBytes(32));
    if (value < ORDER && (!nonzero || value !== 0n)) return value;
  }
}

async function loadNoble() {
  let curve;
  try {
    ({ bls12_381: curve } = await import('@noble/curves/bls12-381.js'));
  } catch (error) {
    if (error.code !== 'ERR_MODULE_NOT_FOUND') throw error;
    throw new Error('BLS12-381 requires npm ci to install @noble/curves.', { cause: error });
  }

  const { Fp, Fp12 } = curve.fields;
  const hashPoint = (bytes, DST) => curve.G1.hashToCurve(bytes, { DST });
  function targetCoefficientsFromBytes(bytes) {
    const coefficients = [];
    for (let offset = 0; offset < bytes.length; offset += 48) {
      const coefficient = integerFromBytes(bytes.subarray(offset, offset + 48));
      if (coefficient >= Fp.ORDER) throw new RangeError('Noncanonical target coefficient');
      coefficients.push(coefficient);
    }
    const fp2 = (at) => ({ c0: coefficients[at], c1: coefficients[at + 1] });
    const fp6 = (at) => ({ c0: fp2(at), c1: fp2(at + 2), c2: fp2(at + 4) });
    return { c0: fp6(0), c1: fp6(6) };
  }
  return {
    Point1: curve.G1.Point,
    Point2: curve.G2.Point,
    hashPoint,
    pairBatch(pairs) {
      return curve.pairingBatch(pairs.map(([g1, g2]) => ({ g1, g2 })));
    },
    targetIdentity: Fp12.ONE,
    targetEqual: (a, b) => Fp12.eql(a, b),
    targetCoefficientsFromBytes,
    targetToBytes(value) {
      // Encode coefficients in tower order c0 then c1, recursively.
      const coefficients = [value.c0, value.c1].flatMap(({ c0, c1, c2 }) => [c0, c1, c2]);
      return Buffer.concat(coefficients.flatMap(({ c0, c1 }) => [
        integerToBytes(c0, 48), integerToBytes(c1, 48),
      ]));
    },
    targetFromBytes(bytes) {
      const value = targetCoefficientsFromBytes(bytes);
      if (!Fp12.eql(Fp12.pow(value, ORDER), Fp12.ONE)) {
        throw new RangeError('Target element is outside the prime-order subgroup');
      }
      return value;
    },
  };
}

const backend = BACKEND === 'algebra-test'
  ? (await import('./algebra-test.mjs')).algebraTestBackend({
    order: ORDER, mod, toInteger: integerFromBytes, toBytes: integerToBytes, digest,
  })
  : await loadNoble();

const pairingWasm = BACKEND === 'bls12-381' && process.env.DA2ONE_PAIRING_WASM === '1'
  ? loadPairingWasm(await loadMclWasm())
  : null;
export const PAIRING_BACKEND = pairingWasm ? 'mcl-wasm' : BACKEND === 'algebra-test' ? BACKEND : '@noble/curves';
export const VECTOR_MILLER_ENABLED = pairingWasm?.vectorMillerEnabled ?? false;
export const POINT_WASM_ENABLED = pairingWasm !== null && process.env.DA2ONE_POINT_WASM !== '0';

const { Point1, Point2 } = backend;
export const G1 = Point1.BASE;
export const G2 = Point2.BASE;

// The raw Fp12 is private, so callers cannot mutate a subgroup-validated element.
const targetValues = new WeakMap();
// Only points built from a canonical, subgroup-checked mcl decoding are cached.
const decodedPointBytes = new WeakMap();
function targetElement(value) {
  const element = Object.freeze(Object.create(null));
  targetValues.set(element, value);
  return element;
}

function isPoint(point, Point, allowIdentity) {
  if (!(point instanceof Point)) return false;
  try {
    if (!decodedPointBytes.has(point)) point.assertValidity();
    return allowIdentity || !point.equals(Point.ZERO);
  } catch {
    return false;
  }
}

export function isG1(point, allowIdentity = false) {
  return isPoint(point, Point1, allowIdentity);
}

export function isG2(point, allowIdentity = false) {
  return isPoint(point, Point2, allowIdentity);
}

export function isGT(value, allowIdentity = false) {
  return targetValues.has(value) && (allowIdentity ||
    !backend.targetEqual(targetValues.get(value), backend.targetIdentity));
}

export function mul(point, scalar) {
  const exponent = mod(scalar);
  return exponent === 0n ? point.constructor.ZERO : point.multiply(exponent);
}

export function copyDecodedNativeG1(point) {
  return pairingWasm?.copyDecodedG1(point) ?? null;
}

// Public verification scalars may use the curve library's variable-time path.
export function mulPublic(point, scalar) {
  const exponent = mod(scalar);
  if (exponent === 0n) return point.constructor.ZERO;
  return typeof point.multiplyUnsafe === 'function'
    ? point.multiplyUnsafe(exponent)
    : point.multiply(exponent);
}

function validatedNonzeroPairs(pairs) {
  return pairs.filter(([left, right]) => {
    if (!isG1(left, true) || !isG2(right, true)) throw new TypeError('Invalid pairing inputs');
    return !left.equals(Point1.ZERO) && !right.equals(Point2.ZERO);
  });
}

export function pair(left, right) {
  const pairs = validatedNonzeroPairs([[left, right]]);
  if (pairs.length === 0) return targetElement(backend.targetIdentity);
  // The native pairing of subgroup-validated inputs is already in GT. Wire
  // inputs still use targetFromBytes, which checks subgroup membership.
  return targetElement(pairingWasm
    ? backend.targetCoefficientsFromBytes(pairingWasm.pairProductBytes(pairs))
    : backend.pairBatch(pairs));
}

export const GT_BASE = pair(G1, G2);

export function gtEqual(a, b) {
  return isGT(a, true) && isGT(b, true) && backend.targetEqual(targetValues.get(a), targetValues.get(b));
}

export function pairProductEqual(leftPairs, rightPairs) {
  const combined = leftPairs.concat(rightPairs.map(([left, right]) => [left.negate(), right]));
  const pairs = validatedNonzeroPairs(combined);
  if (pairs.length === 0) return true;
  return pairingWasm
    ? pairingWasm.pairProductIsOne(pairs)
    : backend.targetEqual(backend.pairBatch(pairs), backend.targetIdentity);
}

// Derive commitments from statement points already validated by the caller.
// Native commitments are compressed in the same format as Noble G1 points.
export function derivePublicG1Commitments(combinations) {
  if (pairingWasm) return pairingWasm.compressG1LinearCombinations(combinations);
  return combinations.map((terms) => terms.reduce(
    (sum, [point, scalar]) => sum.add(mulPublic(point, scalar)), Point1.ZERO,
  ));
}

function checkedBytes(bytes, size) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== size) {
    throw new TypeError(`Expected exactly ${size} bytes`);
  }
  return Buffer.from(bytes);
}

function pointFromBytes(bytes, Point, size) {
  const encoded = checkedBytes(bytes, size);
  if (POINT_WASM_ENABLED) {
    const { affine, native } = Point === Point1 ? pairingWasm.decodeG1(encoded) : pairingWasm.decodeG2(encoded);
    if (affine === null) return Point.ZERO;
    // Noble freezes the outer point. Give G2 its own frozen projective Z in
    // addition to the frozen Fp2 x/y returned by mcl decoding.
    const point = Point === Point1
      ? Point.fromAffine(affine)
      : new Point(affine.x, affine.y, Object.freeze({ ...Point.Fp.ONE }));
    Object.freeze(point.toAffine());
    decodedPointBytes.set(point, encoded);
    pairingWasm.rememberDecodedPoint(point, native);
    return point;
  }
  const point = Point.fromBytes(encoded);
  if (!isPoint(point, Point, true) || !Buffer.from(point.toBytes(true)).equals(encoded)) {
    throw new RangeError('Noncanonical point');
  }
  return point;
}

export function g1FromBytes(bytes) {
  return pointFromBytes(bytes, Point1, 48);
}

export function g2FromBytes(bytes) {
  return pointFromBytes(bytes, Point2, 96);
}

export function gtFromBytes(bytes) {
  const encoded = checkedBytes(bytes, 576);
  if (!pairingWasm) return targetElement(backend.targetFromBytes(encoded));
  const value = backend.targetCoefficientsFromBytes(encoded);
  if (!pairingWasm.targetBytesInSubgroup(encoded)) {
    throw new RangeError('Target element is outside the prime-order subgroup');
  }
  return targetElement(value);
}

export function g1ToBytes(point) {
  if (!isG1(point, true)) throw new TypeError('Expected a G1 point');
  return Buffer.from(decodedPointBytes.get(point) ?? point.toBytes(true));
}

export function g2ToBytes(point) {
  if (!isG2(point, true)) throw new TypeError('Expected a G2 point');
  return Buffer.from(decodedPointBytes.get(point) ?? point.toBytes(true));
}

export function gtToBytes(value) {
  if (!isGT(value, true)) throw new TypeError('Expected a target-group element');
  return backend.targetToBytes(targetValues.get(value));
}

function frame(type, payload) {
  const header = Buffer.alloc(5);
  header[0] = type;
  header.writeUInt32BE(payload.length, 1);
  return Buffer.concat([header, payload]);
}

function encodeValue(value, derivedG1) {
  if (value === null) return frame(0, Buffer.alloc(0));
  if (value instanceof Uint8Array) {
    return derivedG1?.has(value) ? frame(5, value) : frame(1, Buffer.from(value));
  }
  if (typeof value === 'string') {
    const utf8 = Buffer.from(value, 'utf8');
    if (utf8.toString('utf8') !== value) throw new TypeError('Invalid Unicode input');
    return frame(2, utf8);
  }
  if (typeof value === 'bigint' && value >= 0n && value < ORDER) {
    return frame(3, integerToBytes(value, 32));
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return frame(4, integerToBytes(BigInt(value), 8));
  }
  if (value instanceof Point1) return frame(5, derivedG1?.get(value) ?? g1ToBytes(value));
  if (value instanceof Point2) return frame(6, g2ToBytes(value));
  if (isGT(value, true)) return frame(7, gtToBytes(value));
  if (Array.isArray(value)) {
    return frame(8, Buffer.concat(Array.from(value, (entry) => encodeValue(entry, derivedG1))));
  }
  if (typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    return frame(9, Buffer.concat(Object.keys(value).sort().flatMap((key) => [
      encodeValue(key, derivedG1), encodeValue(value[key], derivedG1),
    ])));
  }
  if (typeof value === 'boolean') return frame(10, Buffer.from([value ? 1 : 0]));
  throw new TypeError('Unsupported transcript value');
}

export function encode(value) {
  return encodeValue(value);
}

function hashScalarTranscript(domain, args, derivedG1) {
  const transcript = encodeValue(['DA2One-v1', BACKEND, 'H1', domain, args], derivedG1);
  return mod(integerFromBytes(digest(transcript)));
}

export function hashScalar(domain, ...args) {
  return hashScalarTranscript(domain, args);
}

// Pass only points derived locally from validated G1 inputs by group operations,
// or the canonical compressed encodings computed for those points by the native backend.
// All other transcript points still use the usual validating encoder.
export function hashScalarWithDerivedG1(domain, points, ...args) {
  if (BACKEND === 'algebra-test') return hashScalarTranscript(domain, args);
  const { Fp } = Point1;
  const compressedPoints = new Map();
  const projectivePoints = [];
  for (const point of points) {
    if (point instanceof Uint8Array) {
      if (point.length !== Fp.BYTES) throw new RangeError('Invalid compressed G1 length');
      compressedPoints.set(point, point);
    } else {
      projectivePoints.push(point);
    }
  }
  const inverses = Fp.invertBatch(projectivePoints.map((point) => point.Z));
  for (const [index, point] of projectivePoints.entries()) {
    if (Fp.is0(point.Z)) {
      const bytes = new Uint8Array(Fp.BYTES);
      bytes[0] = 0xc0;
      compressedPoints.set(point, bytes);
    } else {
      const { x, y } = point.toAffine(inverses[index]);
      const bytes = Fp.toBytes(x);
      // BLS12-381 sets the sort flag when y is the larger root.
      bytes[0] |= 0x80 | (2n * y >= Fp.ORDER ? 0x20 : 0);
      compressedPoints.set(point, bytes);
    }
  }
  return hashScalarTranscript(domain, args, compressedPoints);
}

export function hashToG1(point) {
  const domain = 'DA2ONE_V1_H2_BLS12381G1_XMD:SHA-256_SSWU_RO_';
  const compressed = g1ToBytes(point);
  for (let counter = 0; ; counter++) {
    const hash = backend.hashPoint(encode([compressed, counter]), domain);
    if (!hash.equals(Point1.ZERO)) return hash;
  }
}
