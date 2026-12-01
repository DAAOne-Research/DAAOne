import { createHash, randomBytes } from 'node:crypto';
import {
  G1, G2, GT_BASE, ORDER, encode, gtEqual, hashScalar, hashToG1,
  invert, isG1, isG2, isGT, mod, mul, mulPublic, pair, pairProductEqual, scalarRandom,
} from './crypto.mjs';
import {
  proveUser, redeemCommit, redeemVerify, verifyUser,
} from './proofs.mjs';
import { PGen, PPrv, PVer } from './crs.mjs';
import {
  randomizeRepresentative, randomizeRepresentativeSignature, signPreparedRepresentative,
  signRepresentative, verifyRepresentative,
} from './sps-eq.mjs';

class ProtocolError extends Error {}

function requireProtocol(condition, message) {
  if (!condition) throw new ProtocolError(message);
}

const isEpoch = (epoch) => Number.isSafeInteger(epoch) && epoch >= 1;
export const PBB_UPDATE_WINDOW = process.env.DA2ONE_PBB_PRECOMPUTE !== '0' &&
  typeof G1.precompute === 'function' ? 3 : 0;
const isScalar = (value) => typeof value === 'bigint' && value >= 0n && value < ORDER;
const arrayOf = (value, size) => Array.isArray(value) && value.length === size;
const isG1Triple = (value) => arrayOf(value, 3) && value.every((point) => isG1(point));
const samePolicy = (a, b) => a.length === b.length && a.every((tag, i) => tag === b[i]);

function tagHex(tag) {
  requireProtocol(tag instanceof Uint8Array, 'tag must be bytes');
  return Buffer.from(tag).toString('hex');
}

function canonicalPolicy(policy) {
  requireProtocol(Array.isArray(policy), 'policy must list tag hex strings');
  for (const tag of policy) {
    requireProtocol(typeof tag === 'string' && /^(?:[0-9a-f]{2})*$/.test(tag), 'malformed policy tag');
  }
  return Object.freeze([...new Set(policy)].sort());
}

export function policyFor(...tags) {
  return canonicalPolicy(tags.map(tagHex));
}

function boardIndex(issuerId, epoch, publicKeyPoint) {
  return createHash('sha256')
    .update(encode(['DA2One/pbb-index/v2', issuerId, epoch, publicKeyPoint]))
    .digest('hex');
}

function epochAuthorizationMessage(userKey, epoch) {
  // With either the original or randomized user key, this is the same SPS-EQ class.
  return [...userKey, mulPublic(userKey[0], BigInt(epoch))];
}

function frozenProof(proof) {
  for (const item of proof) {
    if (Array.isArray(item)) Object.freeze(item);
  }
  return Object.freeze(proof);
}

const publicState = new WeakMap();
const verifiedIssuers = new WeakSet();

function requirePublicState(deployment) {
  const state = publicState.get(deployment);
  requireProtocol(state, 'unknown deployment');
  return state;
}

export function verifyIssuer(issuerPublic, authorizationCrs) {
  if (!issuerPublic || !PVer(authorizationCrs, ['sign-key', issuerPublic.signingKey], issuerPublic.keyProof)) return false;
  verifiedIssuers.add(issuerPublic);
  return true;
}

function epochSnapshot(deployment, epoch) {
  requireProtocol(isEpoch(epoch), 'invalid epoch');
  const snapshot = deployment.pbb.read(epoch);
  requireProtocol(snapshot && snapshot.epoch === epoch, 'missing PBB snapshot');
  const { verifiedEpochs } = requirePublicState(deployment);
  if (deployment.epochAuthorizationKey) {
    requireProtocol(snapshot.epochKey === null, 'invalid signed authorization snapshot');
  } else if (!verifiedEpochs.has(snapshot)) {
    requireProtocol(PVer(
      deployment.authorizationCrs,
      ['auth-key', [deployment.issuerPublic, epoch, snapshot.epochKey]],
      snapshot.epochProof,
    ), 'invalid PBB snapshot proof');
    verifiedEpochs.add(snapshot);
  }
  return snapshot;
}

export function verifySnapshot(deployment, epoch) {
  return epochSnapshot(deployment, epoch);
}

export function readAuthorizationUpdate(deployment, publicKey, epoch) {
  const snapshot = epochSnapshot(deployment, epoch);
  const { issuerId } = requirePublicState(deployment);
  return snapshot.entries.get(boardIndex(issuerId, epoch, publicKey[1]));
}

export function keygenUser() {
  const secret = scalarRandom();
  const publicPoint = mul(G1, secret);
  const publicKey = Object.freeze([G1, publicPoint, hashToG1(publicPoint)]);
  return Object.freeze({ publicKey, secret, proof: frozenProof(proveUser(publicKey, secret)) });
}

export function acceptPreToken(issuerPublic, user, signature) {
  requireProtocol(verifiedIssuers.has(issuerPublic), 'issuer key has not been pinned and verified');
  requireProtocol(
    verifyUser(user.publicKey, user.proof) && isScalar(user.secret) && user.secret !== 0n &&
    mul(G1, user.secret).equals(user.publicKey[1]), 'invalid user key',
  );
  requireProtocol(verifyRepresentative(issuerPublic.signingKey, user.publicKey, signature), 'invalid pre-token signature');
  return Object.freeze({
    publicKey: Object.freeze([...user.publicKey]), secret: user.secret, signature: Object.freeze([...signature]),
  });
}

export function expand(deployment, pre, tag, epoch) {
  const { issuerPublic, openerPublic, epochAuthorizationKey } = deployment;
  const { issuerId } = requirePublicState(deployment);
  tagHex(tag);
  const snapshot = epochSnapshot(deployment, epoch);
  requireProtocol(verifyRepresentative(issuerPublic.signingKey, pre.publicKey, pre.signature), 'invalid pre-token signature');
  const [base, publicPoint, handle] = pre.publicKey;
  requireProtocol(base.equals(G1) && isScalar(pre.secret) && pre.secret !== 0n &&
    mul(G1, pre.secret).equals(publicPoint) && hashToG1(publicPoint).equals(handle), 'invalid pre-token user key');
  const rawUpdate = snapshot.entries.get(boardIndex(issuerId, epoch, publicPoint));
  const authorized = epochAuthorizationKey
    ? verifyRepresentative(epochAuthorizationKey, epochAuthorizationMessage(pre.publicKey, epoch), rawUpdate)
    : isG1(rawUpdate) && pairProductEqual([[rawUpdate, G2]], [[handle, snapshot.epochKey]]);
  requireProtocol(authorized, 'no valid authorization update');

  const h = hashScalar('tag/v2', issuerId, tag);
  const denominator = mod(h + pre.secret);
  requireProtocol(denominator !== 0n, 'tag gives an undefined GVRF inverse');
  const tau = scalarRandom();
  const r = scalarRandom();
  const { randomizedKey, signature } = randomizeRepresentative(pre.publicKey, pre.signature, tau);
  const evalProof = mul(G2, invert(mod(tau * denominator)));
  const token = Object.freeze({
    serial: pair(randomizedKey[0], evalProof),
    evalProof,
    randomizedKey,
    signature,
    update: epochAuthorizationKey ? randomizeRepresentativeSignature(rawUpdate, tau) : mul(rawUpdate, tau),
    c1: mul(G1, r),
    c2: publicPoint.add(mul(openerPublic[0], r)),
    c3: publicPoint.add(mul(openerPublic[1], r)),
  });
  return Object.freeze({ token, secret: pre.secret, r, tau });
}

function makeContext(deployment, snapshot, policy, tag, token) {
  tagHex(tag);
  return Object.freeze({
    issuerPublic: deployment.issuerPublic,
    issuerId: Buffer.from(requirePublicState(deployment).issuerId),
    openerPublic: deployment.openerPublic,
    epoch: snapshot.epoch,
    epochKey: snapshot.epochKey,
    ...(deployment.epochAuthorizationKey && { epochAuthorizationKey: deployment.epochAuthorizationKey }),
    policy: canonicalPolicy(policy),
    tag: Buffer.from(tag),
    token,
  });
}

export function startRedemption(deployment, expanded, tag, policy, epoch) {
  const snapshot = epochSnapshot(deployment, epoch);
  const { token, secret, r, tau } = expanded;
  const context = makeContext(deployment, snapshot, policy, tag, token);
  const { commitment, respond } = redeemCommit(context, secret, r, tau);
  return {
    first: { epoch, policy: context.policy, tag: Buffer.from(context.tag), token, commitment },
    respond,
  };
}

function validateToken(context) {
  const { issuerPublic, issuerId, epoch, epochKey, epochAuthorizationKey, policy, tag, token } = context;
  requireProtocol(policy.includes(tagHex(tag)), 'tag is disallowed by policy');
  requireProtocol(token && isG1Triple(token.randomizedKey) && isGT(token.serial) && isG2(token.evalProof) &&
    (epochAuthorizationKey ? arrayOf(token.update, 3) : isG1(token.update)) &&
    isG1(token.c1) && isG1(token.c2, true) && isG1(token.c3, true), 'malformed token');
  const [aPoint, bPoint, dPoint] = token.randomizedKey;
  requireProtocol(verifyRepresentative(issuerPublic.signingKey, token.randomizedKey, token.signature), 'invalid token signature');
  const h = hashScalar('tag/v2', issuerId, tag);
  requireProtocol(
    gtEqual(pair(mulPublic(aPoint, h).add(bPoint), token.evalProof), GT_BASE) &&
    gtEqual(pair(aPoint, token.evalProof), token.serial), 'invalid GVRF evaluation',
  );
  const authorized = epochAuthorizationKey
    ? verifyRepresentative(epochAuthorizationKey, epochAuthorizationMessage(token.randomizedKey, epoch), token.update)
    : pairProductEqual([[token.update, G2]], [[dPoint, epochKey]]);
  requireProtocol(authorized, 'same-key authorization check failed');
}

function publicTokenCopy(token) {
  return Object.freeze({
    serial: token.serial,
    evalProof: token.evalProof,
    randomizedKey: Object.freeze([...token.randomizedKey]),
    signature: Object.freeze([...token.signature]),
    update: Array.isArray(token.update) ? Object.freeze([...token.update]) : token.update,
    c1: token.c1,
    c2: token.c2,
    c3: token.c3,
  });
}

export function verifyRedemptionTranscript(deployment, record) {
  requireProtocol(record?.context, 'malformed redemption record');
  const { epoch, epochKey, policy, tag, token } = record.context;
  const snapshot = epochSnapshot(deployment, epoch);
  const correctEpochKey = deployment.epochAuthorizationKey
    ? epochKey === null && snapshot.epochKey === null
    : isG2(epochKey) && epochKey.equals(snapshot.epochKey);
  requireProtocol(correctEpochKey, 'record epoch key does not match PBB');
  const context = makeContext(deployment, snapshot, policy, tag, token);
  validateToken(context);
  requireProtocol(
    redeemVerify(context, record.commitment, record.nonce, record.response), 'invalid redemption proof',
  );
  return context;
}

export function verifyOpen(deployment, record, userKey, proof) {
  try {
    const context = verifyRedemptionTranscript(deployment, record);
    const canonicalRecord = { ...record, context };
    return PVer(deployment.openingCrs, [
      'opening', [deployment.issuerPublic, deployment.openerPublic, canonicalRecord, userKey],
    ], proof);
  } catch {
    return false;
  }
}

export function createMemoryStore() {
  const snapshots = new Map();
  const spent = new Map();
  let current = Object.freeze({ epoch: 0, policy: policyFor() });
  return Object.freeze({
    current: () => current,
    setEpoch(epoch) {
      requireProtocol(isEpoch(epoch) && epoch > current.epoch, 'epoch must increase');
      current = Object.freeze({ ...current, epoch });
    },
    setPolicy(policy) {
      current = Object.freeze({ ...current, policy: canonicalPolicy(policy) });
    },
    publish(snapshot) {
      requireProtocol(snapshot.epoch === current.epoch, 'snapshot epoch is not current');
      requireProtocol(!snapshots.has(snapshot.epoch), 'PBB already has an authorization snapshot for this epoch');
      const entries = new Map(snapshot.entries);
      const header = Object.freeze({
        epoch: snapshot.epoch,
        epochKey: snapshot.epochKey,
        epochProof: snapshot.epochProof,
        entries: Object.freeze({ size: entries.size, get: (index) => entries.get(index) }),
      });
      snapshots.set(snapshot.epoch, header);
    },
    read: (epoch) => snapshots.get(epoch),
    claim({ epoch, policy, tag, serial, record }) {
      if (epoch !== current.epoch || !samePolicy(policy, current.policy)) return 'stale';
      const key = encode([tag, serial]).toString('hex');
      if (spent.has(key)) return 'spent';
      spent.set(key, record);
      return 'accepted';
    },
  });
}

function withPublicState(config, storage, roles = {}) {
  const { issuerPublic, openerPublic, authorizationCrs, openingCrs, epochAuthorizationKey } = config;
  requireProtocol(arrayOf(openerPublic, 2) && openerPublic.every((key) => isG1(key)), 'invalid opener key');
  requireProtocol(verifyIssuer(issuerPublic, authorizationCrs), 'invalid issuer key');
  const issuerIdentity = ['DA2One/issuer-id/v2', authorizationCrs, issuerPublic];
  let signedConfig = {};
  if (epochAuthorizationKey !== undefined) {
    requireProtocol(arrayOf(epochAuthorizationKey, 4) && Array.from(epochAuthorizationKey).every((point) => isG2(point)),
      'invalid fixed epoch authorization key');
    const pinnedKey = Object.freeze([...epochAuthorizationKey]);
    signedConfig = { epochAuthorizationKey: pinnedKey };
    issuerIdentity.push('signed-epoch-authorization', pinnedKey);
  }
  const issuerId = createHash('sha256').update(encode(issuerIdentity)).digest();
  const pbb = Object.freeze({ read: (epoch) => storage.read(epoch) });
  const deployment = Object.freeze({
    issuerPublic, openerPublic, authorizationCrs, openingCrs, pbb, ...signedConfig, ...roles,
  });
  publicState.set(deployment, { storage, issuerId, verifiedEpochs: new WeakSet() });
  return deployment;
}

export function createPublicDeployment(config, storage) {
  return withPublicState(config, storage);
}

export function generateIssuerKeys(authorizationCrs) {
  const signingSecrets = Array.from({ length: 3 }, () => scalarRandom());
  const signingKey = Object.freeze(signingSecrets.map((secret) => mul(G2, secret)));
  const issuerPublic = Object.freeze({
    signingKey,
    keyProof: PPrv(authorizationCrs, ['sign-key', signingKey], signingSecrets),
  });
  return { issuerPublic, signingSecrets };
}

export function generateOpenerKeys() {
  const firstOpenerSecret = scalarRandom();
  let secondOpenerSecret = scalarRandom();
  while (secondOpenerSecret === firstOpenerSecret) secondOpenerSecret = scalarRandom();
  const openerPublic = Object.freeze([mul(G1, firstOpenerSecret), mul(G1, secondOpenerSecret)]);
  return { openerPublic, openerSecrets: [firstOpenerSecret, secondOpenerSecret] };
}

export function setup({ storage = createMemoryStore(), crs = {}, signedAuthorization = false } = {}) {
  const authorizationCrs = crs.authorization ?? PGen('authorization');
  const openingCrs = crs.opening ?? PGen('opening');
  const { issuerPublic, signingSecrets } = generateIssuerKeys(authorizationCrs);
  const { openerPublic, openerSecrets: [firstOpenerSecret] } = generateOpenerKeys();
  const epochSigningSecrets = signedAuthorization ? Array.from({ length: 4 }, () => scalarRandom()) : null;
  const signedConfig = epochSigningSecrets
    ? { epochAuthorizationKey: Object.freeze(epochSigningSecrets.map((secret) => mul(G2, secret))) }
    : {};
  const registrations = new Map();
  let eligibleAtEpochStart = [];

  const issuer = Object.freeze({
    issue(publicKey, proof) {
      const { epoch } = storage.current();
      requireProtocol(isEpoch(epoch), 'no active epoch');
      requireProtocol(verifyUser(publicKey, proof), 'invalid registration proof');
      const id = encode(publicKey).toString('hex');
      const signature = signRepresentative(publicKey, signingSecrets);
      if (!registrations.has(id)) {
        requireProtocol(isEpoch(epoch + 1), 'no representable eligibility epoch');
        const registration = { publicKey: Object.freeze([...publicKey]), eligibleFrom: epoch + 1 };
        if (epochSigningSecrets) {
          // Precompute the two private, epoch-independent terms once per user.
          registration.epochSigningBasis = mul(publicKey[1], epochSigningSecrets[1])
            .add(mul(publicKey[2], epochSigningSecrets[2]));
        } else if (PBB_UPDATE_WINDOW) {
          // The public handle is fixed across epochs. Own the point so its
          // precomputation window cannot be changed through a caller's key.
          const handle = G1.constructor.fromAffine(publicKey[2].toAffine());
          registration.authorizationBase = handle.precompute(PBB_UPDATE_WINDOW, false);
        }
        registrations.set(id, registration);
      }
      return signature;
    },
    control(publicKey, target) {
      requireProtocol(isG1Triple(publicKey), 'invalid registered key');
      const registration = registrations.get(encode(publicKey).toString('hex'));
      requireProtocol(registration, 'unknown registered key');
      requireProtocol(
        target === Infinity || (isEpoch(target) && target > storage.current().epoch),
        'control requires a future epoch',
      );
      registration.eligibleFrom = target;
    },
    advanceEpoch(epoch) {
      requireProtocol(isEpoch(epoch) && epoch > storage.current().epoch, 'epoch must increase');
      const eligible = [...registrations.values()]
        .filter((registration) => registration.eligibleFrom <= epoch);
      storage.setEpoch(epoch);
      eligibleAtEpochStart = eligible;
    },
    publishPolicy(policy) {
      const canonical = canonicalPolicy(policy);
      storage.setPolicy(canonical);
      return canonical;
    },
    publishAuth() {
      const { epoch } = storage.current();
      requireProtocol(isEpoch(epoch), 'no active epoch');
      requireProtocol(!storage.read(epoch), 'PBB already has an authorization snapshot for this epoch');
      let header;
      let makeUpdate;
      if (epochSigningSecrets) {
        // Sum for (G1, X, H, epoch·G1): only the common term depends on the epoch.
        const epochSigningTerm = mul(G1, mod(epochSigningSecrets[0] + BigInt(epoch) * epochSigningSecrets[3]));
        makeUpdate = ({ epochSigningBasis }) => signPreparedRepresentative(epochSigningTerm.add(epochSigningBasis));
        header = { epoch, epochKey: null };
      } else {
        const secret = scalarRandom();
        const epochKey = mul(G2, secret);
        const epochProof = PPrv(authorizationCrs, ['auth-key', [issuerPublic, epoch, epochKey]], secret);
        makeUpdate = ({ authorizationBase, publicKey }) => mul(authorizationBase ?? publicKey[2], secret);
        header = { epoch, epochKey, epochProof };
      }
      const { issuerId } = requirePublicState(deployment);
      const entries = new Map();
      for (const registration of eligibleAtEpochStart) {
        const index = boardIndex(issuerId, epoch, registration.publicKey[1]);
        requireProtocol(!entries.has(index), 'PBB index collision');
        entries.set(index, makeUpdate(registration));
      }
      storage.publish({ ...header, entries });
      return storage.read(epoch);
    },
  });
  const opener = Object.freeze({
    open(record) {
      const context = verifyRedemptionTranscript(deployment, record);
      const { c1, c2 } = context.token;
      const publicPoint = c2.subtract(mul(c1, firstOpenerSecret));
      requireProtocol(isG1(publicPoint), 'opening recovered an invalid user key');
      const userKey = Object.freeze([G1, publicPoint, hashToG1(publicPoint)]);
      const statement = ['opening', [issuerPublic, openerPublic, { ...record, context }, userKey]];
      return { userKey, proof: PPrv(openingCrs, statement, firstOpenerSecret) };
    },
  });
  const deployment = withPublicState({
    issuerPublic, openerPublic, authorizationCrs, openingCrs, ...signedConfig,
  }, storage, { issuer, opener });
  return deployment;
}

export function createVerifier(deployment) {
  const { storage } = requirePublicState(deployment);
  return Object.freeze({
    begin(first) {
      const { epoch, policy, tag, token, commitment } = first;
      const current = storage.current();
      requireProtocol(epoch === current.epoch && samePolicy(canonicalPolicy(policy), current.policy), 'stale epoch or policy');
      const contextInput = makeContext(deployment, epochSnapshot(deployment, epoch), policy, tag, token);
      requireProtocol(isScalar(commitment), 'invalid redemption commitment');
      validateToken(contextInput);
      const context = Object.freeze({ ...contextInput, token: publicTokenCopy(token) });
      const nonce = randomBytes(16);
      let used = false;
      return {
        nonce: Buffer.from(nonce),
        finish(response) {
          requireProtocol(!used, 'verifier session already used');
          used = true;
          requireProtocol(redeemVerify(context, commitment, nonce, response), 'invalid redemption proof');
          const recordResponse = Object.freeze([...response.slice(0, 3), Buffer.from(response[3])]);
          const record = Object.freeze({ context, commitment, nonce: Buffer.from(nonce), response: recordResponse });
          const disposition = storage.claim({
            epoch, policy: context.policy, tag: context.tag, serial: context.token.serial, record,
          });
          requireProtocol(disposition !== 'stale', 'stale epoch or policy');
          requireProtocol(disposition === 'accepted', 'tag already spent');
          return record;
        },
      };
    },
  });
}
