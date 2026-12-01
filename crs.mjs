import {
  G1, G2, ORDER, encode, hashScalarWithDerivedG1, hashToG1, isG1, isG2, mod, mul, mulPublic, scalarRandom,
} from './crypto.mjs';
import { extractChunkedEpoch, proveChunkedEpoch, simulateChunkedEpoch, verifyChunkedEpoch } from './epoch-chunk-proof.mjs';
import { reconstructLegacyBitCommitments } from './epoch-wasm.mjs';

const SCALAR_BITS = ORDER.toString(2).length;
const ZERO = mul(G1, 0n);
const PURPOSES = new Set(['authorization', 'baseline-authorization', 'opening']);
const precomputedEncryptionKeys = new WeakSet();

function isTuple(value, length) {
  if (!Array.isArray(value) || value.length !== length) return false;
  for (let index = 0; index < length; index += 1) {
    if (!Object.hasOwn(value, index)) return false;
  }
  return true;
}

function isScalar(value) {
  return typeof value === 'bigint' && value >= 0n && value < ORDER;
}

function isWitness(value) {
  return isScalar(value) && value !== 0n;
}

function isCrs(crs) {
  if (!PURPOSES.has(crs?.purpose) || !isG1(crs.encryptionKey) || !isG1(crs.simulationKey)) return false;
  if (crs.scheme !== undefined && (crs.scheme !== 'chunked' || crs.purpose !== 'authorization')) return false;
  const keys = crs.scheme === 'chunked' ? [crs.encryptionKey, crs.simulationKey] : [crs.encryptionKey];
  for (const key of keys) {
    if (typeof key.precompute === 'function' && !precomputedEncryptionKeys.has(key)) {
      key.precompute(8);
      precomputedEncryptionKeys.add(key);
    }
  }
  return true;
}

function usesChunkedEpoch(crs, statement) {
  return crs.scheme === 'chunked' && statement[0] === 'auth-key';
}

function matchesTrapdoor(crs, trapdoor) {
  return isCrs(crs) && isWitness(trapdoor?.decryptionKey) && isWitness(trapdoor.simulationKey) &&
    crs.encryptionKey.equals(mul(G1, trapdoor.decryptionKey)) &&
    crs.simulationKey.equals(mul(G1, trapdoor.simulationKey));
}

// Key generation has the same distribution in real and trapdoor modes.
export function PTGen(purpose, { scheme = purpose === 'authorization' ? 'chunked' : 'bit' } = {}) {
  if (!PURPOSES.has(purpose)) throw new TypeError('Invalid CRS purpose');
  if (scheme !== 'bit' && (scheme !== 'chunked' || purpose !== 'authorization')) {
    throw new TypeError('Invalid CRS scheme for this purpose');
  }
  const trapdoor = Object.freeze({
    decryptionKey: scalarRandom(),
    simulationKey: scalarRandom(),
  });
  const crs = Object.freeze({
    purpose,
    encryptionKey: mul(G1, trapdoor.decryptionKey),
    simulationKey: mul(G1, trapdoor.simulationKey),
    ...(scheme === 'chunked' && { scheme }),
  });
  return { crs, trapdoor };
}

export function PGen(purpose, options) {
  return PTGen(purpose, options).crs;
}

function isSigningKey(key, arity) {
  return isTuple(key, arity) && key.every((point) => isG2(point));
}

function isUserKey(key) {
  return isTuple(key, 3) && isG1(key[0]) && G1.equals(key[0]) && isG1(key[1]) &&
    isG1(key[2]) && hashToG1(key[1]).equals(key[2]);
}

// Each row contains the (base, target) equations for one scalar.
function relationRows(crs, statement) {
  if (!isCrs(crs) || !isTuple(statement, 2)) return null;
  const [tag, fields] = statement;
  if (tag === 'sign-key' && (crs.purpose === 'authorization' || crs.purpose === 'baseline-authorization')) {
    const arity = crs.purpose === 'authorization' ? 3 : 2;
    if (!isSigningKey(fields, arity)) return null;
    return fields.map((point) => [[G2, point]]);
  }
  if (tag === 'auth-key' && crs.purpose === 'authorization') {
    if (!isTuple(fields, 3)) return null;
    const [issuerPublic, epoch, epochKey] = fields;
    if (!isSigningKey(issuerPublic?.signingKey, 3) ||
        !Number.isSafeInteger(epoch) || epoch < 1 || !isG2(epochKey)) return null;
    return [[[G2, epochKey]]];
  }
  if (tag === 'opening' && crs.purpose === 'opening') {
    if (!isTuple(fields, 4)) return null;
    const [issuerPublic, openerPublic, record, userKey] = fields;
    if (!isSigningKey(issuerPublic?.signingKey, 3) || !isTuple(openerPublic, 2) ||
        !openerPublic.every((point) => isG1(point)) || !isUserKey(userKey)) return null;
    const token = record?.context?.token;
    if (!isG1(token?.c1) || !isG1(token?.c2, true)) return null;
    return [[[G1, openerPublic[0]], [token.c1, token.c2.subtract(userKey[1])]]];
  }
  return null;
}

function satisfyRows(rows, witnesses) {
  return isTuple(witnesses, rows.length) && witnesses.every((witness, index) =>
    isWitness(witness) && rows[index].every(([base, target]) => mul(base, witness).equals(target)));
}

function encryptBits(encryptionKey, witness) {
  return Array.from({ length: SCALAR_BITS }, (_, index) => {
    const bit = Number((witness >> BigInt(index)) & 1n);
    const randomness = scalarRandom();
    const mask = mul(encryptionKey, randomness);
    return {
      bit,
      randomness,
      ciphertext: [mul(G1, randomness), bit === 0 ? mask : mask.add(G1)],
    };
  });
}

function weightedRandomness(bits) {
  let randomness = 0n;
  for (let index = bits.length - 1; index >= 0; index -= 1) {
    randomness = mod(2n * randomness + bits[index].randomness);
  }
  return randomness;
}

function weightedCiphertext(ciphertexts) {
  let first = ZERO;
  let second = ZERO;
  for (let index = ciphertexts.length - 1; index >= 0; index -= 1) {
    const [left, right] = ciphertexts[index];
    first = first.add(first).add(left);
    second = second.add(second).add(right);
  }
  return [first, second];
}

function schnorrCommitment(base, target, challenge, response, multiply = mul) {
  return multiply(base, response).subtract(multiply(target, challenge));
}

function reconstructBit(encryptionKey, ciphertext, bit, challenge, response) {
  const [left, right] = ciphertext;
  const target = bit === 0 ? right : right.subtract(G1);
  return [
    schnorrCommitment(G1, left, challenge, response, mulPublic),
    schnorrCommitment(encryptionKey, target, challenge, response, mulPublic),
  ];
}

function commitBit(encryptionKey, { bit, randomness }) {
  const mask = scalarRandom(false);
  const otherChallenge = scalarRandom(false);
  const otherResponse = scalarRandom(false);
  const commitments = [];
  commitments[bit] = [mul(G1, mask), mul(encryptionKey, mask)];
  // The prover knows the ciphertext randomness, so it can express both
  // simulated-branch commitments using the reusable G1 and encryption bases.
  const simulatedMask = mod(otherResponse - otherChallenge * randomness);
  const bitOffset = mul(G1, otherChallenge);
  const maskedEncryptionKey = mul(encryptionKey, simulatedMask);
  commitments[1 - bit] = [
    mul(G1, simulatedMask),
    bit === 0 ? maskedEncryptionKey.add(bitOffset) : maskedEncryptionKey.subtract(bitOffset),
  ];
  return {
    commitments,
    respond(challenge) {
      const bitChallenge = mod(challenge - otherChallenge);
      const bitResponse = mod(mask + bitChallenge * randomness);
      return bit === 0
        ? [bitChallenge, bitResponse, otherResponse]
        : [otherChallenge, otherResponse, bitResponse];
    },
  };
}

function commitRow(encryptionKey, row, bits, witness) {
  const bitStates = bits.map((bit) => commitBit(encryptionKey, bit));
  const maskWitness = scalarRandom(false);
  const maskRandomness = scalarRandom(false);
  const aggregateRandomness = weightedRandomness(bits);
  return {
    commitments: [
      bitStates.map(({ commitments }) => commitments),
      [
        mul(G1, maskRandomness),
        mul(G1, maskWitness).add(mul(encryptionKey, maskRandomness)),
        ...row.map(([base]) => mul(base, maskWitness)),
      ],
    ],
    respond(challenge) {
      return [
        bitStates.map((state) => state.respond(challenge)),
        [mod(maskWitness + challenge * witness), mod(maskRandomness + challenge * aggregateRandomness)],
      ];
    },
  };
}

function reconstructRow(encryptionKey, row, ciphertexts, challenge, responses) {
  const [bitResponses, [witnessResponse, randomnessResponse]] = responses;
  const [aggregateLeft, aggregateRight] = weightedCiphertext(ciphertexts);
  // Verifiers checked these points. Simulators constructed them using group operations.
  const bitCommitments = reconstructLegacyBitCommitments(encryptionKey, ciphertexts, bitResponses, challenge) ??
    ciphertexts.map((ciphertext, index) => {
      const [zeroChallenge, zeroResponse, oneResponse] = bitResponses[index];
      return [
        reconstructBit(encryptionKey, ciphertext, 0, zeroChallenge, zeroResponse),
        reconstructBit(encryptionKey, ciphertext, 1, mod(challenge - zeroChallenge), oneResponse),
      ];
    });
  return [
    bitCommitments,
    [
      schnorrCommitment(G1, aggregateLeft, challenge, randomnessResponse, mulPublic),
      mulPublic(G1, witnessResponse).add(
        schnorrCommitment(encryptionKey, aggregateRight, challenge, randomnessResponse, mulPublic),
      ),
      ...row.map(([base, target]) => schnorrCommitment(base, target, challenge, witnessResponse, mulPublic)),
    ],
  ];
}

function challengeFor(crs, statement, ciphertexts, witnessCommitments, simulationCommitment) {
  const derivedG1 = witnessCommitments.flatMap(([bits, aggregate]) => [
    ...bits.flat(2), ...aggregate.filter((point) => point instanceof G1.constructor),
  ]);
  derivedG1.push(simulationCommitment);
  return hashScalarWithDerivedG1(
    'crs/bit-elgamal-or/v1', derivedG1, crs, statement, ciphertexts, witnessCommitments, simulationCommitment,
  );
}

function freezeProof(value) {
  if (Array.isArray(value)) {
    value.forEach(freezeProof);
    Object.freeze(value);
  }
  return value;
}

function formatProof(ciphertexts, challenge, simulationChallenge, simulationResponse, responses) {
  return Object.freeze({
    ciphertexts: freezeProof(ciphertexts),
    challenge,
    simulationChallenge,
    simulationResponse,
    responses: freezeProof(responses),
  });
}

export function PPrv(crs, statement, witness) {
  const rows = relationRows(crs, statement);
  const witnesses = statement?.[0] === 'sign-key' ? witness : [witness];
  if (!rows || !satisfyRows(rows, witnesses)) throw new TypeError('Invalid CRS proof statement or witness');
  if (usesChunkedEpoch(crs, statement)) return proveChunkedEpoch(crs, statement, witness);
  const bits = witnesses.map((scalar) => encryptBits(crs.encryptionKey, scalar));
  const ciphertexts = bits.map((vector) => vector.map(({ ciphertext }) => ciphertext));
  const states = rows.map((row, index) => commitRow(crs.encryptionKey, row, bits[index], witnesses[index]));
  const witnessCommitments = states.map(({ commitments }) => commitments);
  const simulationChallenge = scalarRandom(false);
  const simulationResponse = scalarRandom(false);
  const simulationCommitment = schnorrCommitment(G1, crs.simulationKey, simulationChallenge, simulationResponse);
  const challenge = challengeFor(crs, statement, ciphertexts, witnessCommitments, simulationCommitment);
  const witnessChallenge = mod(challenge - simulationChallenge);
  return formatProof(
    ciphertexts, challenge, simulationChallenge, simulationResponse,
    states.map((state) => state.respond(witnessChallenge)),
  );
}

function isScalarTuple(value, length) {
  return isTuple(value, length) && value.every(isScalar);
}

function isProof(proof, width) {
  if (!proof || ![proof.challenge, proof.simulationChallenge, proof.simulationResponse].every(isScalar)) return false;
  if (!isTuple(proof.ciphertexts, width) || !proof.ciphertexts.every((vector) =>
    isTuple(vector, SCALAR_BITS) && vector.every((pair) =>
      isTuple(pair, 2) && isG1(pair[0]) && isG1(pair[1], true)))) return false;
  return isTuple(proof.responses, width) && proof.responses.every((row) =>
    isTuple(row, 2) && isTuple(row[0], SCALAR_BITS) &&
    row[0].every((response) => isScalarTuple(response, 3)) && isScalarTuple(row[1], 2));
}

export function PVer(crs, statement, proof) {
  try {
    const rows = relationRows(crs, statement);
    if (!rows) return false;
    if (usesChunkedEpoch(crs, statement)) return verifyChunkedEpoch(crs, statement, proof);
    if (!isProof(proof, rows.length)) return false;
    const { ciphertexts, challenge, simulationChallenge, simulationResponse, responses } = proof;
    const witnessChallenge = mod(challenge - simulationChallenge);
    const witnessCommitments = rows.map((row, index) =>
      reconstructRow(crs.encryptionKey, row, ciphertexts[index], witnessChallenge, responses[index]));
    const simulationCommitment = schnorrCommitment(G1, crs.simulationKey, simulationChallenge, simulationResponse, mulPublic);
    return challenge === challengeFor(crs, statement, ciphertexts, witnessCommitments, simulationCommitment);
  } catch {
    return false;
  }
}

function randomResponses() {
  return [
    Array.from({ length: SCALAR_BITS }, () => Array.from({ length: 3 }, () => scalarRandom(false))),
    [scalarRandom(false), scalarRandom(false)],
  ];
}

export function PSim(crs, trapdoor, statement) {
  const rows = relationRows(crs, statement);
  if (!rows || !matchesTrapdoor(crs, trapdoor)) throw new TypeError('Invalid CRS statement or trapdoor');
  if (usesChunkedEpoch(crs, statement)) return simulateChunkedEpoch(crs, trapdoor, statement);
  const ciphertexts = rows.map(() => encryptBits(crs.encryptionKey, 0n).map(({ ciphertext }) => ciphertext));
  const witnessChallenge = scalarRandom(false);
  const responses = rows.map(randomResponses);
  const witnessCommitments = rows.map((row, index) =>
    reconstructRow(crs.encryptionKey, row, ciphertexts[index], witnessChallenge, responses[index]));
  const simulationMask = scalarRandom(false);
  const simulationCommitment = mul(G1, simulationMask);
  const challenge = challengeFor(crs, statement, ciphertexts, witnessCommitments, simulationCommitment);
  const simulationChallenge = mod(challenge - witnessChallenge);
  const simulationResponse = mod(simulationMask + simulationChallenge * trapdoor.simulationKey);
  return formatProof(ciphertexts, challenge, simulationChallenge, simulationResponse, responses);
}

function decryptBits(ciphertexts, decryptionKey) {
  let witness = 0n;
  for (let index = ciphertexts.length - 1; index >= 0; index -= 1) {
    const [left, right] = ciphertexts[index];
    const digit = right.subtract(mul(left, decryptionKey));
    if (!digit.equals(ZERO) && !digit.equals(G1)) return null;
    witness = mod(2n * witness + (digit.equals(G1) ? 1n : 0n));
  }
  return witness;
}

export function PExt(crs, trapdoor, statement, proof) {
  try {
    if (!matchesTrapdoor(crs, trapdoor) || !PVer(crs, statement, proof)) return null;
    const rows = relationRows(crs, statement);
    if (usesChunkedEpoch(crs, statement)) {
      const witness = extractChunkedEpoch(trapdoor, proof);
      return satisfyRows(rows, [witness]) ? witness : null;
    }
    const witnesses = proof.ciphertexts.map((ciphertexts) => decryptBits(ciphertexts, trapdoor.decryptionKey));
    if (!satisfyRows(rows, witnesses)) return null;
    return statement[0] === 'sign-key' ? witnesses : witnesses[0];
  } catch {
    return null;
  }
}

export function proofBytes(proof) {
  return encode(proof).length;
}
