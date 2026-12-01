import { G1, copyDecodedNativeG1, g1ToBytes, mod } from './crypto.mjs';
import { loadMclWasm } from './mcl-wasm-context.mjs';

const mcl = process.env.DA2ONE_ALGEBRA_TEST === '1' || process.env.DA2ONE_EPOCH_WASM === '0'
  ? null
  : await loadMclWasm();
export const EPOCH_WASM_ENABLED = mcl !== null;
export const RECONSTRUCT_BATCH_ENABLED = EPOCH_WASM_ENABLED && process.env.DA2ONE_RECONSTRUCT_BATCH !== '0';

// The WASM helper uses stack allocations for its temporary point array.
const NORMALIZE_BATCH_SIZE = 64;

function nativeG1(point) {
  const decoded = RECONSTRUCT_BATCH_ENABLED ? copyDecodedNativeG1(point) : null;
  if (decoded) return decoded;
  const result = new mcl.G1();
  result.deserialize(g1ToBytes(point));
  return result;
}

function nativeScalar(scalar) {
  const result = new mcl.Fr();
  result.setBigEndianMod(Buffer.from(scalar.toString(16).padStart(64, '0'), 'hex'));
  return result;
}

function publicScalarConverter() {
  if (!RECONSTRUCT_BATCH_ENABLED) return nativeScalar;
  const converted = new Map();
  return (scalar) => {
    if (!converted.has(scalar)) converted.set(scalar, nativeScalar(scalar));
    return converted.get(scalar);
  };
}

function reconstruct(base, target, challenge, response, scalar) {
  return mcl.mulVec([base, target], [scalar(response), scalar(mod(-challenge))]);
}

function batchNormalize(points) {
  for (let index = 0; index < points.length; index += NORMALIZE_BATCH_SIZE) {
    mcl.normalizeVec(points.slice(index, index + NORMALIZE_BATCH_SIZE));
  }
}

// The verifier validates the proof inputs first. Both MSM scalars are public.
export function reconstructBitCommitments(simulationKey, bitCommitments, bitResponses, challenge) {
  if (!EPOCH_WASM_ENABLED) return null;
  const base = nativeG1(simulationKey);
  const generator = nativeG1(G1);
  const scalar = publicScalarConverter();
  const commitments = bitCommitments.map((commitment, index) => {
    const point = nativeG1(commitment);
    const [zeroChallenge, zeroResponse, oneResponse] = bitResponses[index];
    return [
      reconstruct(base, point, zeroChallenge, zeroResponse, scalar),
      reconstruct(base, mcl.sub(point, generator), mod(challenge - zeroChallenge), oneResponse, scalar),
    ];
  });
  if (RECONSTRUCT_BATCH_ENABLED) batchNormalize(commitments.flat());
  return commitments.map((pair) => pair.map((point) => point.serialize()));
}

export function reconstructLegacyBitCommitments(encryptionKey, ciphertexts, bitResponses, challenge) {
  if (!EPOCH_WASM_ENABLED) return null;
  const base = nativeG1(encryptionKey);
  const generator = nativeG1(G1);
  const scalar = publicScalarConverter();
  const commitments = ciphertexts.map(([left, right], index) => {
    const leftPoint = nativeG1(left);
    const rightPoint = nativeG1(right);
    const [zeroChallenge, zeroResponse, oneResponse] = bitResponses[index];
    const oneChallenge = mod(challenge - zeroChallenge);
    return [
      [
        reconstruct(generator, leftPoint, zeroChallenge, zeroResponse, scalar),
        reconstruct(base, rightPoint, zeroChallenge, zeroResponse, scalar),
      ],
      [
        reconstruct(generator, leftPoint, oneChallenge, oneResponse, scalar),
        reconstruct(base, mcl.sub(rightPoint, generator), oneChallenge, oneResponse, scalar),
      ],
    ];
  });
  if (RECONSTRUCT_BATCH_ENABLED) batchNormalize(commitments.flat(2));
  return commitments.map((branches) => branches.map((pair) => pair.map((point) => point.serialize())));
}
