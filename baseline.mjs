// Same-stack reference implementation of Faut et al., Sections 4 and 7, Figure 8.
import {
  G1, G2, GT_BASE, ORDER, encode, gtEqual, hashScalar, invert, isG1, isG2, isGT,
  mod, mul, mulPublic, pair, scalarRandom,
} from './crypto.mjs';
import { PGen, PPrv, PVer } from './crs.mjs';
import { randomizeRepresentative, signRepresentative, verifyRepresentative } from './sps-eq.mjs';

const deployments = new WeakMap();
const localParameters = new WeakMap();

function isScalar(value) {
  return typeof value === 'bigint' && value >= 0n && value < ORDER;
}

function isUserKey(publicKey) {
  return Array.isArray(publicKey) && publicKey.length === 2 && isG1(publicKey[0]) && isG1(publicKey[1]);
}

function isIssuerKey(signingKey) {
  return Array.isArray(signingKey) && signingKey.length === 2 && isG2(signingKey[0]) && isG2(signingKey[1]);
}

// The original GVRF input is a scalar. Benchmark applications can also pass
// the same byte tags used by DA2One, mapped into the original input space.
export function baselineInputScalar(issuerPublic, tag) {
  if (isScalar(tag)) return tag;
  if (!(tag instanceof Uint8Array)) throw new TypeError('Expected a scalar or byte tag.');
  return hashScalar('Baseline-GVRF/tag', issuerPublic.signingKey, tag);
}

function policyScalar(issuerPublic, value) {
  if (typeof value !== 'string') return baselineInputScalar(issuerPublic, value);
  if (!/^(?:[0-9a-f]{2})*$/.test(value)) throw new TypeError('Expected a lowercase hexadecimal policy tag.');
  return baselineInputScalar(issuerPublic, Buffer.from(value, 'hex'));
}

export function setupBaselineParameters() {
  return PGen('baseline-authorization');
}

export function setupBaseline({ crs, keyProofSystem } = {}) {
  const secrets = Array.from({ length: 2 }, () => scalarRandom());
  const signingKey = Object.freeze(secrets.map((secret) => mul(G2, secret)));
  const pinnedCrs = crs ?? (keyProofSystem ? null : setupBaselineParameters());
  const keyProof = keyProofSystem
    ? keyProofSystem.prove(signingKey, secrets)
    : PPrv(pinnedCrs, ['sign-key', signingKey], secrets);
  const issuerPublic = Object.freeze({ signingKey, keyProof });
  localParameters.set(issuerPublic, { crs: pinnedCrs, keyProofSystem });
  const state = { policy: new Set(), spent: new Set() };
  const issuer = Object.freeze({
    issue(publicKey) {
      if (!isUserKey(publicKey)) throw new TypeError('Invalid GVRF public key.');
      return signRepresentative(publicKey, secrets);
    },
    publishPolicy(policy) {
      state.policy = new Set(Array.from(policy, (value) => policyScalar(issuerPublic, value)));
      return Object.freeze([...state.policy]);
    },
  });
  const deployment = Object.freeze({ crs: pinnedCrs, issuer, issuerPublic });
  deployments.set(deployment, state);
  return deployment;
}

// VerSSetup authenticates the tuple of public key, proof, and pinned CRS
// once during setup, outside the original per-token measurement.
export function verifyBaselineIssuer(issuerPublic, { crs, keyProofSystem } = localParameters.get(issuerPublic) ?? {}) {
  if (!isIssuerKey(issuerPublic?.signingKey)) return false;
  const { signingKey, keyProof } = issuerPublic;
  if (keyProofSystem) return Boolean(keyProofSystem.verify(signingKey, keyProof));
  return PVer(crs, ['sign-key', signingKey], keyProof);
}

export function keygenBaselineUser() {
  const secret = scalarRandom();
  return Object.freeze({ secret, publicKey: Object.freeze([G1, mul(G1, secret)]) });
}

export function acceptBaselinePreToken(issuerPublic, user, signature) {
  const { publicKey, secret } = user;
  if (!isUserKey(publicKey) || !publicKey[0].equals(G1) || !isScalar(secret) || secret === 0n ||
      !verifyRepresentative(issuerPublic.signingKey, publicKey, signature)) {
    throw new Error('Invalid GVRF pre-token.');
  }
  // The caller retains its own user key and pins the group public key at VerSSetup.
  return Object.freeze({ publicKey, secret, signature: Object.freeze([...signature]) });
}

export function expandBaseline(issuerPublic, pre, tag) {
  const x = baselineInputScalar(issuerPublic, tag);
  const denominator = mod(x + pre.secret);
  if (denominator === 0n) throw new RangeError('GVRF exponent is undefined at this input.');
  if (!verifyRepresentative(issuerPublic.signingKey, pre.publicKey, pre.signature)) {
    throw new Error('Invalid GVRF pre-token for this group.');
  }
  const tau = scalarRandom();
  const { randomizedKey, signature } = randomizeRepresentative(pre.publicKey, pre.signature, tau);
  const evalProof = mul(G2, invert(mod(tau * denominator)));
  const serial = pair(randomizedKey[0], evalProof);
  const token = Object.freeze({ serial, evalProof, randomizedKey, signature });
  return Object.freeze({ token, tau });
}

function verifyEvaluation(issuerPublic, x, token) {
  if (!isUserKey(token?.randomizedKey) || !isG2(token.evalProof) || !isGT(token.serial) ||
      !verifyRepresentative(issuerPublic.signingKey, token.randomizedKey, token.signature)) return false;
  const [first, second] = token.randomizedKey;
  return gtEqual(pair(mulPublic(first, x).add(second), token.evalProof), GT_BASE) &&
    gtEqual(pair(first, token.evalProof), token.serial);
}

export function verifyBaselineToken(issuerPublic, tag, token) {
  if (!isIssuerKey(issuerPublic?.signingKey) || (!isScalar(tag) && !(tag instanceof Uint8Array))) return false;
  return verifyEvaluation(issuerPublic, baselineInputScalar(issuerPublic, tag), token);
}

export function judgeBaseline(issuerPublic, publicKey, tag, token, tau) {
  if (!isUserKey(publicKey) || !isScalar(tau) || tau === 0n || !verifyBaselineToken(issuerPublic, tag, token)) {
    return false;
  }
  return publicKey.every((point, index) => mul(point, tau).equals(token.randomizedKey[index]));
}

export function createBaselineVerifier(deployment) {
  const state = deployments.get(deployment);
  if (!state) throw new TypeError('Expected a baseline deployment.');
  const { issuerPublic } = deployment;
  return Object.freeze({
    redeem(tag, token) {
      if (!isScalar(tag) && !(tag instanceof Uint8Array)) return false;
      const x = baselineInputScalar(issuerPublic, tag);
      if (!state.policy.has(x) || !verifyEvaluation(issuerPublic, x, token)) return false;
      const spendKey = encode([x, token.serial]).toString('hex');
      if (state.spent.has(spendKey)) return false;
      state.spent.add(spendKey);
      return true;
    },
  });
}

// Same typed serialization as DA2One. The original paper uses RELIC's point
// encodings, so its published payload sizes use a different wire convention.
export function encodeBaselineIssuanceRequest(publicKey) {
  return encode(publicKey);
}

export function encodeBaselineIssuanceReply(signature, distributionPolicy) {
  return encode(distributionPolicy === undefined ? signature : [signature, distributionPolicy]);
}

export function encodeBaselineRedemption(issuerPublic, tag, token) {
  return encode([baselineInputScalar(issuerPublic, tag), token.serial, token.evalProof, token.randomizedKey, token.signature]);
}
