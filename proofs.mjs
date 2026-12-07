import { randomBytes } from 'node:crypto';
import {
  G1, ORDER, derivePublicG1Commitments, hashScalar, hashScalarWithDerivedG1,
  hashToG1, isG1, isG2, isGT, mod, mul, scalarRandom,
} from './crypto.mjs';

const NONCE_BYTES = 16;

function isScalar(value) {
  return typeof value === 'bigint' && value >= 0n && value < ORDER;
}

function isWitness(value) {
  return isScalar(value) && value !== 0n;
}

function randomMask() {
  return scalarRandom(false);
}

function isTuple(value, length) {
  return Array.isArray(value) && value.length === length &&
    Array.from({ length }, (_, index) => Object.hasOwn(value, index)).every(Boolean);
}

function isNonce(value) {
  return value instanceof Uint8Array && value.length === NONCE_BYTES;
}

function isUserKey(key) {
  return isTuple(key, 3) && G1.equals(key[0]) && isG1(key[1]) &&
    isG1(key[2]) && hashToG1(key[1]).equals(key[2]);
}

function isSigningKey(key) {
  return isTuple(key, 3) && key.every((point) => isG2(point));
}

function isOpenerKey(key) {
  return isTuple(key, 2) && key.every((point) => isG1(point));
}

function isEpoch(epoch) {
  return Number.isSafeInteger(epoch) && epoch >= 1;
}

function isScalarProof(proof) {
  return isTuple(proof, 2) && proof.every(isScalar);
}

function reconstruct(base, response, target, challenge) {
  return mul(base, response).subtract(mul(target, challenge));
}

export function proveUser(publicKey, secret) {
  if (!isUserKey(publicKey) || !isWitness(secret) || !mul(G1, secret).equals(publicKey[1])) {
    throw new TypeError('Invalid user key or witness');
  }
  const mask = randomMask();
  const challenge = hashScalar('ukey', publicKey, mul(G1, mask));
  return [challenge, mod(mask + challenge * secret)];
}

export function verifyUser(publicKey, proof) {
  try {
    if (!isUserKey(publicKey) || !isScalarProof(proof)) return false;
    const [challenge, response] = proof;
    const commitment = reconstruct(G1, response, publicKey[1], challenge);
    return challenge === hashScalar('ukey', publicKey, commitment);
  } catch {
    return false;
  }
}

function isRedemptionContext(context) {
  const token = context?.token;
  if (token == null) return false;
  const fixedKey = context.epochAuthorizationKey;
  const authorizationMatches = fixedKey === undefined
    ? isG2(context.epochKey) && isG1(token.update)
    : isTuple(fixedKey, 4) && fixedKey.every((point) => isG2(point)) && context.epochKey === null &&
      isTuple(token.update, 3) && isG1(token.update[0], true) && isG1(token.update[1]) && isG2(token.update[2]);
  return authorizationMatches && isSigningKey(context.issuerPublic?.signingKey) &&
    context.issuerId instanceof Uint8Array && context.issuerId.length === 32 &&
    isOpenerKey(context.openerPublic) && isEpoch(context.epoch) &&
    Array.isArray(context.policy) && context.tag instanceof Uint8Array &&
    isTuple(token.randomizedKey, 3) && token.randomizedKey.every((point) => isG1(point)) &&
    isG1(token.c1) && isG1(token.c2, true) && isG1(token.c3, true) &&
    isG2(token.evalProof) && isGT(token.serial);
}

function redemptionFields(context) {
  const { issuerId, openerPublic, epoch, epochKey, policy, tag, token } = context;
  return [issuerId, openerPublic, epoch, epochKey, policy, tag, token];
}

export function redeemCommit(context, secret, r, tau) {
  if (!isRedemptionContext(context) || ![secret, r, tau].every(isWitness)) {
    throw new TypeError('Invalid redemption context or witnesses');
  }
  const [A] = context.token.randomizedKey;
  const [opener1, opener2] = context.openerPublic;
  const [alpha, beta, gamma] = [randomMask(), randomMask(), randomMask()];
  const salt = randomBytes(NONCE_BYTES);
  const maskedSecret = mul(G1, alpha);
  const commitments = [
    mul(A, alpha),
    mul(G1, beta),
    maskedSecret.add(mul(opener1, beta)),
    mul(G1, gamma),
    maskedSecret.add(mul(opener2, beta)),
  ];
  const fields = redemptionFields(context);
  const commitment = hashScalar('com', ...fields, salt, ...commitments);
  let used = false;
  return {
    commitment,
    respond(nonce) {
      if (used || !isNonce(nonce)) return null;
      used = true;
      const challenge = hashScalar('chal', ...fields, commitment, nonce);
      return [mod(alpha + challenge * secret), mod(beta + challenge * r),
        mod(gamma + challenge * tau), salt];
    },
  };
}

export function redeemVerify(context, commitment, nonce, response) {
  try {
    if (!isRedemptionContext(context) || !isScalar(commitment) || !isNonce(nonce) ||
        !isTuple(response, 4)) return false;
    const [za, zr, ztau, salt] = response;
    if (![za, zr, ztau].every(isScalar) || !isNonce(salt)) return false;

    const [A, B] = context.token.randomizedKey;
    const [opener1, opener2] = context.openerPublic;
    const { c1, c2, c3 } = context.token;
    const fields = redemptionFields(context);
    const challenge = hashScalar('chal', ...fields, commitment, nonce);
    const negativeChallenge = mod(-challenge);
    const commitments = derivePublicG1Commitments([
      [[A, za], [B, negativeChallenge]],
      [[G1, zr], [c1, negativeChallenge]],
      [[G1, za], [opener1, zr], [c2, negativeChallenge]],
      [[G1, ztau], [A, negativeChallenge]],
      [[G1, za], [opener2, zr], [c3, negativeChallenge]],
    ]);
    return commitment === hashScalarWithDerivedG1('com', commitments, ...fields, salt, ...commitments);
  } catch {
    return false;
  }
}

export function proveOpening(issuerPublic, openerPublic, record, userKey, secret) {
  const token = record?.context?.token;
  if (!isUserKey(userKey) || !isOpenerKey(openerPublic) || !isWitness(secret) ||
      !token || !isG1(token.c1) || !isG1(token.c2, true) ||
      !mul(G1, secret).equals(openerPublic[0]) ||
      !token.c2.subtract(mul(token.c1, secret)).equals(userKey[1])) {
    throw new TypeError('Invalid opening statement or witness');
  }
  const mask = randomMask();
  const t1 = mul(G1, mask);
  const t2 = mul(token.c1, mask);
  const challenge = hashScalar('open', issuerPublic, openerPublic, record, userKey, t1, t2);
  return [challenge, mod(mask + challenge * secret)];
}

export function verifyOpening(issuerPublic, openerPublic, record, userKey, proof) {
  try {
    const token = record?.context?.token;
    if (!isUserKey(userKey) || !isOpenerKey(openerPublic) || !isScalarProof(proof) ||
        !token || !isG1(token.c1) || !isG1(token.c2, true)) return false;
    const [challenge, response] = proof;
    const t1 = reconstruct(G1, response, openerPublic[0], challenge);
    const t2 = reconstruct(token.c1, response, token.c2.subtract(userKey[1]), challenge);
    return challenge === hashScalar('open', issuerPublic, openerPublic, record, userKey, t1, t2);
  } catch {
    return false;
  }
}
