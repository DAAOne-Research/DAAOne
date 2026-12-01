import { G1, G2, ORDER, invert, isG1, isG2, mod, mul, pairProductEqual, scalarRandom } from './crypto.mjs';

function validVector(vector, predicate, length) {
  return Array.isArray(vector) && vector.length === length &&
    Array.from(vector).every(predicate);
}

function isSecret(value) {
  return typeof value === 'bigint' && value > 0n && value < ORDER;
}

function isMessage(message, length) {
  return length >= 2 && validVector(message, (point) => isG1(point), length);
}

// Fuchsbauer, Hanser, and Slamanig, Scheme 1 (ePrint 2014/944).
export function signRepresentative(message, secrets) {
  const length = secrets?.length;
  if (!validVector(secrets, isSecret, length) || !isMessage(message, length)) {
    throw new TypeError('Invalid SPS-EQ message or signing key.');
  }
  const sum = message.reduce((total, point, index) => total.add(mul(point, secrets[index])), G1.constructor.ZERO);
  return signPreparedRepresentative(sum);
}

// The issuer may cache terms of this private signing-key weighted group sum.
export function signPreparedRepresentative(sum) {
  const nonce = scalarRandom();
  const inverse = invert(nonce);
  return Object.freeze([mul(sum, nonce), mul(G1, inverse), mul(G2, inverse)]);
}

export function verifyRepresentative(signingKey, message, signature) {
  const length = signingKey?.length;
  if (!validVector(signingKey, (point) => isG2(point), length) || !isMessage(message, length) ||
      !Array.isArray(signature) || signature.length !== 3) return false;
  const [z, y, yHat] = signature;
  if (!isG1(z, true) || !isG1(y) || !isG2(yHat)) return false;
  return pairProductEqual(message.map((point, index) => [point, signingKey[index]]), [[z, yHat]]) &&
    pairProductEqual([[y, G2]], [[G1, yHat]]);
}

// The caller verifies the original certificate before requesting ChgRep.
export function randomizeRepresentative(message, signature, tau) {
  const randomizedSignature = randomizeRepresentativeSignature(signature, tau);
  return {
    randomizedKey: Object.freeze(message.map((point) => mul(point, tau))),
    signature: randomizedSignature,
  };
}

// The caller already has, or can derive, the same scaled message vector.
export function randomizeRepresentativeSignature(signature, tau) {
  if (!isSecret(tau)) throw new TypeError('Invalid SPS-EQ randomization scalar.');
  const psi = scalarRandom();
  const inverse = invert(psi);
  const [z, y, yHat] = signature;
  return Object.freeze([mul(z, mod(tau * psi)), mul(y, inverse), mul(yHat, inverse)]);
}
