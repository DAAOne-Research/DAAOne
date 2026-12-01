import { performance } from 'node:perf_hooks';
import {
  acceptBaselinePreToken, expandBaseline, setupBaseline, setupBaselineParameters,
  verifyBaselineIssuer, verifyBaselineToken,
} from './baseline.mjs';
import { hashScalar } from './crypto.mjs';
import { policyFor } from './protocol.mjs';
import { wire } from './wire.mjs';

// Original GVRF accepts scalar inputs. Retain the same input across issuer
// rotations so the same user and application tag still produce one serial.
function inputFor(tag) {
  if (!(tag instanceof Uint8Array)) throw new TypeError('Expected a byte tag.');
  return hashScalar('GVRF-Control/tag', tag);
}

function checkUserIndex(index, size) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= size) {
    throw new RangeError('Expected a registered user index.');
  }
}

export function createGvrfControlBaseline({
  users, tags, verifierCount = 1, storage, reissueMode = 'eager', cutoffAtStart = false,
}) {
  if (!Array.isArray(users) || users.length === 0) throw new TypeError('Expected a nonempty roster.');
  if (!Array.isArray(tags)) throw new TypeError('Expected an array of byte tags.');
  if (!Number.isSafeInteger(verifierCount) || verifierCount < 1) {
    throw new RangeError('Expected at least one verifier.');
  }
  if (!['eager', 'on-demand'].includes(reissueMode)) {
    throw new TypeError('Expected eager or on-demand reissuance.');
  }
  if (typeof cutoffAtStart !== 'boolean' || (cutoffAtStart && reissueMode !== 'on-demand')) {
    throw new TypeError('Early cutoff requires on-demand reissuance.');
  }
  if (storage.current().epoch !== 0) throw new Error('GVRF control baseline requires a fresh store.');

  const roster = users.map(({ publicKey, secret }) => ({ publicKey: Object.freeze([...publicKey]), secret }));
  const registeredKeys = new Set(roster.map(({ publicKey }) => wire.baselineIssueRequest.encode(publicKey).toString('hex')));
  if (registeredKeys.size !== roster.length) throw new Error('The GVRF roster must contain unique keys.');
  const policy = policyFor(...tags);
  const allowedInputs = new Map(policy.map((tag) => [tag, inputFor(Buffer.from(tag, 'hex'))]));
  const crs = setupBaselineParameters();
  let state = { epoch: 0, authorized: Array(roster.length).fill(true) };

  function issueFor(issuer, authorized, index, request) {
    checkUserIndex(index, roster.length);
    if (!authorized[index]) throw new Error('Registered user is suspended.');
    const requestedKey = wire.baselineIssueRequest.decode(request);
    if (!requestedKey.every((point, coordinate) => point.equals(roster[index].publicKey[coordinate]))) {
      throw new Error('GVRF reissue request did not match the registered caller.');
    }
    return wire.baselineIssueResponse.encode(issuer.issue(requestedKey));
  }

  function rotate(changes = []) {
    const started = performance.now();
    const authorized = [...state.authorized];
    const changedUsers = new Set();
    let newlySuspended = 0;
    let newlyRestored = 0;
    for (const [index, canIssue] of changes) {
      checkUserIndex(index, roster.length);
      if (typeof canIssue !== 'boolean' || changedUsers.has(index)) {
        throw new TypeError('Expected one boolean authorization update per user.');
      }
      changedUsers.add(index);
      if (authorized[index] !== canIssue) {
        if (canIssue) newlyRestored += 1;
        else newlySuspended += 1;
      }
      authorized[index] = canIssue;
    }
    const epoch = state.epoch + 1;
    const authorizationReady = performance.now();
    let cutoffSinceStart = null;
    const earlyCutoff = cutoffAtStart && epoch > 1;
    if (earlyCutoff) {
      storage.setEpoch(epoch);
      cutoffSinceStart = performance.now() - started;
    }
    const generationStarted = performance.now();
    const { issuer, issuerPublic } = setupBaseline({ crs });
    const keyReady = performance.now();
    // Verifiers start with the pinned CRS. Every rotation delivers a new key
    // and proof, and every verifier checks its own decoded context.
    const contextBytes = wire.publicContext.encode({ epoch, issuerPublic });
    const verifiers = Array.from({ length: verifierCount }, () => {
      const context = wire.publicContext.decode(contextBytes);
      if (context.epoch !== epoch || !verifyBaselineIssuer(context.issuerPublic, { crs })) {
        throw new Error('Invalid rotated GVRF issuer context.');
      }
      return context.issuerPublic;
    });
    const verifiersReady = performance.now();
    const verifiedIssuer = verifiers[0];
    const preTokens = Array(roster.length).fill(null);
    const clientIssuers = new WeakMap();
    let issued = 0;
    let requestBytes = 0;
    let replyBytes = 0;
    let issuerReissueTime = 0;
    let clientReissueTime = 0;
    let firstPreTokenAccepted = null;
    let lastPreTokenAccepted = null;

    // The loop models authenticated reissue requests by registered callers.
    // Each client checks its new signature under the verified issuer context.
    // Initial registration issues to everyone in both modes. Later on-demand
    // rotations leave acquisition to the users who actually visit.
    const reissueEntries = reissueMode === 'on-demand' && epoch > 1 ? [] : roster.entries();
    for (const [index, user] of reissueEntries) {
      if (!authorized[index]) continue;
      const requestStarted = performance.now();
      const request = wire.baselineIssueRequest.encode(user.publicKey);
      const requestReady = performance.now();
      const response = issueFor(issuer, authorized, index, request);
      const responseReady = performance.now();
      preTokens[index] = acceptBaselinePreToken(verifiedIssuer, user, wire.baselineIssueResponse.decode(response));
      clientIssuers.set(preTokens[index], verifiedIssuer);
      const accepted = performance.now();
      issuerReissueTime += responseReady - requestReady;
      clientReissueTime += requestReady - requestStarted + accepted - responseReady;
      issued += 1;
      requestBytes += request.length;
      replyBytes += response.length;
      lastPreTokenAccepted = accepted - started;
      firstPreTokenAccepted ??= lastPreTokenAccepted;
    }
    const reissueReady = performance.now();
    const invalidatedPreTokens = state.preTokens?.filter(Boolean).length ?? 0;
    // Early cutoff makes old tokens fail their atomic spend claim while the
    // replacement context is prepared. All generations retain spent serials.
    if (epoch === 1) storage.setPolicy(policy);
    if (!earlyCutoff) {
      storage.setEpoch(epoch);
      cutoffSinceStart = performance.now() - started;
    }
    state = { epoch, issuer, authorized, preTokens, verifiers, contextBytes, clientIssuers };
    const ready = performance.now();
    const eligible = authorized.filter(Boolean).length;

    return {
      epoch,
      elapsed_ms: ready - started,
      cutoff_since_start_ms: cutoffSinceStart,
      timing_ms: {
        authorization_change: authorizationReady - started,
        issuer_key_and_proof: keyReady - generationStarted,
        verifier_install: verifiersReady - keyReady,
        reissue: reissueReady - verifiersReady,
        reissue_issuer: issuerReissueTime,
        reissue_clients: clientReissueTime,
        activation: ready - reissueReady,
        all_verifiers_proof_checked_since_start: verifiersReady - started,
        first_pre_token_accepted_since_start: firstPreTokenAccepted,
        last_pre_token_accepted_since_start: lastPreTokenAccepted,
      },
      counts: {
        registered: roster.length,
        eligible,
        suspended: roster.length - eligible,
        newly_suspended: newlySuspended,
        newly_restored: newlyRestored,
        issued,
        reissued: epoch === 1 ? 0 : issued,
        clients_contacting_issuer: issued,
        invalidated_pre_tokens: invalidatedPreTokens,
      },
      bytes: {
        issuer_context: contextBytes.length,
        issuer_context_to_verifiers: contextBytes.length * verifierCount,
        reissue_requests: requestBytes,
        reissue_replies: replyBytes,
      },
    };
  }

  const initial = rotate();
  return Object.freeze({
    initial,
    get epoch() { return state.epoch; },
    reissueMode,
    rotate,
    publicContext({ includeCrs = false } = {}) {
      if (includeCrs) {
        return wire.publicContext.encode({ epoch: state.epoch, issuerPublic: state.verifiers[0], crs });
      }
      return Buffer.from(state.contextBytes);
    },
    preToken(index) {
      checkUserIndex(index, roster.length);
      return state.preTokens[index];
    },
    acquirePreToken(index) {
      const started = performance.now();
      checkUserIndex(index, roster.length);
      if (!state.authorized[index]) throw new Error('Registered user is suspended.');
      const timing = {
        context_decode: 0, issuer_key_verify: 0, request_encode: 0,
        issuer_issue: 0, response_decode: 0, client_accept: 0,
      };
      const bytes = { issuer_context_to_client: 0, reissue_request: 0, reissue_reply: 0 };
      const existing = state.preTokens[index];
      if (existing) {
        return {
          preToken: existing, acquired: false, epoch: state.epoch,
          elapsed_ms: performance.now() - started, timing_ms: timing, bytes,
        };
      }

      // Every returning client decodes and verifies the replacement public key
      // against its pinned CRS. Verifier-side checks are not reused here.
      const decodeStarted = performance.now();
      const context = wire.publicContext.decode(state.contextBytes);
      const decoded = performance.now();
      if (context.epoch !== state.epoch || !verifyBaselineIssuer(context.issuerPublic, { crs })) {
        throw new Error('Invalid rotated GVRF client context.');
      }
      const verified = performance.now();
      const user = roster[index];
      const request = wire.baselineIssueRequest.encode(user.publicKey);
      const encoded = performance.now();
      const response = issueFor(state.issuer, state.authorized, index, request);
      const issued = performance.now();
      const signature = wire.baselineIssueResponse.decode(response);
      const responseDecoded = performance.now();
      const preToken = acceptBaselinePreToken(context.issuerPublic, user, signature);
      const accepted = performance.now();
      state.preTokens[index] = preToken;
      // Expansion uses only the verified signing key. The large proof can be
      // released after this client's check instead of retained for each user.
      state.clientIssuers.set(preToken, Object.freeze({ signingKey: context.issuerPublic.signingKey }));
      return {
        preToken, acquired: true, epoch: state.epoch, elapsed_ms: accepted - started,
        timing_ms: {
          context_decode: decoded - decodeStarted,
          issuer_key_verify: verified - decoded,
          request_encode: encoded - verified,
          issuer_issue: issued - encoded,
          response_decode: responseDecoded - issued,
          client_accept: accepted - responseDecoded,
        },
        bytes: {
          issuer_context_to_client: state.contextBytes.length,
          reissue_request: request.length,
          reissue_reply: response.length,
        },
      };
    },
    // The surrounding application supplies the authenticated roster index.
    issueFor(index, request) {
      return issueFor(state.issuer, state.authorized, index, request);
    },
    expand(preToken, tag) {
      const issuerPublic = state.clientIssuers.get(preToken) ?? state.verifiers[0];
      return expandBaseline(issuerPublic, preToken, inputFor(tag)).token;
    },
    redeem(verifierIndex, tag, token) {
      if (!Number.isSafeInteger(verifierIndex) || verifierIndex < 0 || verifierIndex >= verifierCount) {
        throw new RangeError('Expected a verifier index.');
      }
      const issuerPublic = state.verifiers[verifierIndex];
      if (!(tag instanceof Uint8Array)) return false;
      const x = allowedInputs.get(Buffer.from(tag).toString('hex'));
      if (x === undefined) return false;
      let decoded;
      try {
        decoded = wire.baselineRedeem.decode(wire.baselineRedeem.encode({ x, token }));
        if (!verifyBaselineToken(issuerPublic, decoded.x, decoded.token)) return false;
      } catch {
        return false;
      }
      return storage.claim({ epoch: state.epoch, policy, tag, serial: decoded.token.serial }) === 'accepted';
    },
  });
}
