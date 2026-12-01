import {
  G1, G2, ORDER, g1ToBytes, hashScalarWithDerivedG1, isG1, mod, mul, mulPublic, scalarRandom,
} from './crypto.mjs';
import { reconstructBitCommitments } from './epoch-wasm.mjs';

const CHUNK_BITS = 16;
const CHUNK_RADIX = 1n << BigInt(CHUNK_BITS);
const CHUNK_COUNT = Math.ceil(ORDER.toString(2).length / CHUNK_BITS);
const BIT_COUNT = CHUNK_COUNT * CHUNK_BITS;
const ZERO = G1.constructor.ZERO;
const SEARCH_WIDTH = 1 << (CHUNK_BITS / 2);
let babySteps;

function reconstruct(base, target, challenge, response, multiply) {
  return multiply(base, response).subtract(multiply(target, challenge));
}

function weightedScalars(values, radix) {
  return values.reduceRight((sum, value) => mod(radix * sum + value), 0n);
}

function weightedCommitment(bits, offset) {
  let point = ZERO;
  for (let index = offset + CHUNK_BITS - 1; index >= offset; index -= 1) {
    point = point.add(point).add(bits[index]);
  }
  return point;
}

function exactBit(key, bit) {
  // Use one hiding commitment per bit while encrypting only complete chunks.
  const blinding = scalarRandom(false);
  const commitment = mul(key, blinding).add(bit ? G1 : ZERO);
  const mask = scalarRandom(false);
  const otherChallenge = scalarRandom(false);
  const otherResponse = scalarRandom(false);
  const commitments = [];
  commitments[bit] = mul(key, mask);
  const offset = mul(G1, otherChallenge);
  const otherMask = mul(key, mod(otherResponse - otherChallenge * blinding));
  commitments[1 - bit] = bit ? otherMask.subtract(offset) : otherMask.add(offset);
  return {
    blinding,
    commitment,
    commitments,
    respond(challenge) {
      const realChallenge = mod(challenge - otherChallenge);
      const realResponse = mod(mask + realChallenge * blinding);
      return bit ? [otherChallenge, otherResponse, realResponse] : [realChallenge, realResponse, otherResponse];
    },
  };
}

function encodeChunks(crs, witness) {
  return Array.from({ length: CHUNK_COUNT }, (_, index) => {
    const digit = (witness >> BigInt(index * CHUNK_BITS)) & (CHUNK_RADIX - 1n);
    const randomness = scalarRandom();
    return {
      digit,
      randomness,
      ciphertext: [mul(G1, randomness), mul(G1, digit).add(mul(crs.encryptionKey, randomness))],
    };
  });
}

function bindChunk(crs, chunk, bits) {
  // The exponent of G1 must be the same digit in the ciphertext and the weighted bit commitments.
  const bitBlinding = weightedScalars(bits.map(({ blinding }) => blinding), 2n);
  const digitMask = scalarRandom(false);
  const nonceMask = scalarRandom(false);
  const bitMask = scalarRandom(false);
  const digitCommitment = mul(G1, digitMask);
  return {
    digitMask,
    commitments: [
      mul(G1, nonceMask),
      digitCommitment.add(mul(crs.encryptionKey, nonceMask)),
      digitCommitment.add(mul(crs.simulationKey, bitMask)),
    ],
    respond(challenge) {
      return [
        mod(digitMask + challenge * chunk.digit),
        mod(nonceMask + challenge * chunk.randomness),
        mod(bitMask + challenge * bitBlinding),
      ];
    },
  };
}

function reconstructCommitments(crs, epochKey, proof, challenge) {
  const { ciphertexts, bitCommitments, bitResponses, chunkResponses } = proof;
  const bitProof = reconstructBitCommitments(crs.simulationKey, bitCommitments, bitResponses, challenge) ??
    bitCommitments.map((point, index) => {
      const [zeroChallenge, zeroResponse, oneResponse] = bitResponses[index];
      return [
        reconstruct(crs.simulationKey, point, zeroChallenge, zeroResponse, mulPublic),
        reconstruct(crs.simulationKey, point.subtract(G1), mod(challenge - zeroChallenge), oneResponse, mulPublic),
      ];
    });
  const chunkProof = ciphertexts.map(([left, right], index) => {
    const [digit, nonce, blinding] = chunkResponses[index];
    const digitPoint = mulPublic(G1, digit);
    return [
      reconstruct(G1, left, challenge, nonce, mulPublic),
      digitPoint.add(reconstruct(crs.encryptionKey, right, challenge, nonce, mulPublic)),
      digitPoint.add(reconstruct(
        crs.simulationKey, weightedCommitment(bitCommitments, index * CHUNK_BITS), challenge, blinding, mulPublic,
      )),
    ];
  });
  const aggregateResponse = weightedScalars(chunkResponses.map(([digit]) => digit), CHUNK_RADIX);
  return [bitProof, chunkProof, reconstruct(G2, epochKey, challenge, aggregateResponse, mulPublic)];
}

function challengeFor(crs, statement, proof, commitments, simulationCommitment) {
  const [bitProof, chunkProof] = commitments;
  return hashScalarWithDerivedG1(
    'crs/epoch-chunked-elgamal-or/v1', [...bitProof.flat(), ...chunkProof.flat(), simulationCommitment],
    crs, statement, proof.ciphertexts, proof.bitCommitments,
    commitments, simulationCommitment,
  );
}

function freezeProof(proof) {
  for (const key of ['ciphertexts', 'bitResponses', 'chunkResponses']) {
    proof[key].forEach(Object.freeze);
    Object.freeze(proof[key]);
  }
  Object.freeze(proof.bitCommitments);
  return Object.freeze(proof);
}

export function proveChunkedEpoch(crs, statement, witness) {
  const chunks = encodeChunks(crs, witness);
  const bits = Array.from({ length: BIT_COUNT }, (_, index) =>
    exactBit(crs.simulationKey, Number((witness >> BigInt(index)) & 1n)));
  const bindings = chunks.map((chunk, index) =>
    bindChunk(crs, chunk, bits.slice(index * CHUNK_BITS, (index + 1) * CHUNK_BITS)));
  const proof = {
    ciphertexts: chunks.map(({ ciphertext }) => ciphertext),
    bitCommitments: bits.map(({ commitment }) => commitment),
    simulationChallenge: scalarRandom(false),
    simulationResponse: scalarRandom(false),
  };
  const commitments = [
    bits.map((bit) => bit.commitments),
    bindings.map((binding) => binding.commitments),
    mul(G2, weightedScalars(bindings.map(({ digitMask }) => digitMask), CHUNK_RADIX)),
  ];
  const simulationCommitment = reconstruct(
    G1, crs.simulationKey, proof.simulationChallenge, proof.simulationResponse, mul,
  );
  proof.challenge = challengeFor(crs, statement, proof, commitments, simulationCommitment);
  const challenge = mod(proof.challenge - proof.simulationChallenge);
  proof.bitResponses = bits.map((bit) => bit.respond(challenge));
  proof.chunkResponses = bindings.map((binding) => binding.respond(challenge));
  return freezeProof(proof);
}

function isList(value, length, validate) {
  if (!Array.isArray(value) || value.length !== length) return false;
  for (let index = 0; index < length; index += 1) {
    if (!Object.hasOwn(value, index) || !validate(value[index])) return false;
  }
  return true;
}

function isScalar(value) {
  return typeof value === 'bigint' && value >= 0n && value < ORDER;
}

export function verifyChunkedEpoch(crs, statement, proof) {
  const scalars = (tuple) => isList(tuple, 3, isScalar);
  if (!proof || ![proof.challenge, proof.simulationChallenge, proof.simulationResponse].every(isScalar) ||
      !isList(proof.ciphertexts, CHUNK_COUNT, (pair) => isList(pair, 2, (point) => isG1(point, true)) && isG1(pair[0])) ||
      !isList(proof.bitCommitments, BIT_COUNT, (point) => isG1(point, true)) ||
      !isList(proof.bitResponses, BIT_COUNT, scalars) || !isList(proof.chunkResponses, CHUNK_COUNT, scalars)) return false;
  const commitments = reconstructCommitments(crs, statement[1][2], proof, mod(proof.challenge - proof.simulationChallenge));
  const simulationCommitment = reconstruct(
    G1, crs.simulationKey, proof.simulationChallenge, proof.simulationResponse, mulPublic,
  );
  return proof.challenge === challengeFor(crs, statement, proof, commitments, simulationCommitment);
}

export function simulateChunkedEpoch(crs, trapdoor, statement) {
  const challenge = scalarRandom(false);
  const responses = () => [scalarRandom(false), scalarRandom(false), scalarRandom(false)];
  const proof = {
    ciphertexts: encodeChunks(crs, 0n).map(({ ciphertext }) => ciphertext),
    bitCommitments: Array.from({ length: BIT_COUNT }, () => mul(crs.simulationKey, scalarRandom(false))),
    bitResponses: Array.from({ length: BIT_COUNT }, responses),
    chunkResponses: Array.from({ length: CHUNK_COUNT }, responses),
  };
  const commitments = reconstructCommitments(crs, statement[1][2], proof, challenge);
  const mask = scalarRandom(false);
  proof.challenge = challengeFor(crs, statement, proof, commitments, mul(G1, mask));
  proof.simulationChallenge = mod(proof.challenge - challenge);
  proof.simulationResponse = mod(mask + proof.simulationChallenge * trapdoor.simulationKey);
  return freezeProof(proof);
}

function pointKey(point) {
  // These points come from already verified ciphertexts and internal additions.
  // Affine lookup avoids repeating subgroup checks for every giant step.
  if (typeof point.toAffine === 'function') {
    const { x, y } = point.toAffine();
    return `${x.toString(16)}:${y.toString(16)}`;
  }
  return g1ToBytes(point).toString('hex');
}

function recoverChunk(point) {
  if (!babySteps) {
    babySteps = new Map();
    let step = ZERO;
    for (let index = 0; index < SEARCH_WIDTH; index += 1) {
      babySteps.set(pointKey(step), index);
      step = step.add(G1);
    }
  }
  const giantStep = mulPublic(G1, BigInt(SEARCH_WIDTH));
  for (let giant = 0; giant < SEARCH_WIDTH; giant += 1) {
    const baby = babySteps.get(pointKey(point));
    if (baby !== undefined) return BigInt(giant * SEARCH_WIDTH + baby);
    point = point.subtract(giantStep);
  }
  return null;
}

export function extractChunkedEpoch(trapdoor, proof) {
  const chunks = [];
  for (const [left, right] of proof.ciphertexts) {
    const digit = recoverChunk(right.subtract(mul(left, trapdoor.decryptionKey)));
    if (digit === null) return null;
    chunks.push(digit);
  }
  return weightedScalars(chunks, CHUNK_RADIX);
}
