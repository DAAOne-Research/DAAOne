import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';

import { acceptBaselinePreToken, expandBaseline, verifyBaselineIssuer } from './baseline.mjs';
import { hashScalar } from './crypto.mjs';
import { createPublicDeployment, expand, startRedemption, verifySnapshot } from './protocol.mjs';
import { createSqliteStore } from './storage.mjs';
import { wire } from './wire.mjs';

let scheme;
let databasePath;
let clientContext;
let baselineCrs;
let activeReader;
let busy = false;
let initialized = false;
let nextRpc = 1;
const pending = new Map();

function send(message) {
  if (!process.connected) throw new Error('client worker parent is disconnected');
  process.send(message, error => {
    if (error) {
      for (const request of pending.values()) request.reject(error);
      pending.clear();
      process.exitCode = 1;
    }
  });
}

function rpc(operation, request, payload, sessionId) {
  const id = nextRpc++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    send({
      kind: 'rpc', id, operation, userIndex: request.userIndex,
      verifier: request.verifier, payload, ...(sessionId !== undefined && { sessionId }),
    });
  });
}

function timed(operation) {
  const start = performance.now();
  const value = operation();
  return { value, ms: performance.now() - start };
}

function isGvrf() {
  return scheme === 'gvrf' || scheme === 'gvrf_on_demand';
}

function initialize(message) {
  assert.equal(initialized, false, 'client worker is already initialized');
  scheme = message.scheme;
  assert.ok(['da2one', 'epoch_signature', 'gvrf', 'gvrf_on_demand'].includes(scheme));
  databasePath = message.path;
  const context = wire.publicContext.decode(message.contextBytes);
  if (isGvrf()) {
    baselineCrs = context.crs;
    assert.ok(baselineCrs, 'GVRF worker requires a pinned CRS');
    assert.equal(verifyBaselineIssuer(context.issuerPublic, { crs: baselineCrs }), true);
  } else {
    assert.equal(context.epochAuthorizationKey !== undefined, scheme === 'epoch_signature');
    clientContext = createPublicDeployment(context, {
      read(epoch) {
        assert.ok(activeReader, 'client request has no active epoch reader');
        return activeReader.read(epoch);
      },
    });
  }
  initialized = true;
  return true;
}

async function boardRequest(request) {
  const started = performance.now();
  const signed = scheme === 'epoch_signature';
  const publicKey = wire.value.decode(request.userKeyBytes);
  const signature = wire.issueResponse.decode(request.signatureBytes);
  const pre = { publicKey, secret: BigInt(request.secret), signature };
  const opening = timed(() => createSqliteStore(databasePath, { signedAuthorization: signed }));
  activeReader = opening.value;
  let prepared;
  let headerBytes;
  try {
    const snapshot = verifySnapshot(clientContext, request.epoch);
    const headerCodec = signed ? wire.signedEpochHeader : wire.epochHeader;
    headerBytes = headerCodec.encode(snapshot).length;
    const expanded = expand(clientContext, pre, request.tag, request.epoch);
    prepared = startRedemption(clientContext, expanded, request.tag, request.policy, request.epoch);
  } finally {
    activeReader.close();
    activeReader = undefined;
  }
  const preparedAt = performance.now();
  const firstCodec = signed ? wire.signedRedeemFirst : wire.redeemFirst;
  const firstBytes = firstCodec.encode(prepared.first);
  const challenge = await rpc('begin', request, firstBytes);
  assert.ok(challenge && challenge.sessionId !== undefined && challenge.payload);
  const response = prepared.respond(wire.redeemChallenge.decode(challenge.payload));
  assert.ok(response, 'client did not answer verifier challenge');
  const responseBytes = wire.redeemResponse.encode(response);
  const accepted = await rpc('finish', request, responseBytes, challenge.sessionId);
  const completed = performance.now();
  assert.equal(accepted, true, 'valid board client request was rejected');
  return {
    accepted, elapsed_ms: completed - started,
    client_prepare_ms: preparedAt - started, redemption_ms: completed - preparedAt,
    client_reader_open_ms: opening.ms, reissued: false, reissue_timing_ms: {},
    bytes: {
      issuer_context_to_client: 0, reissue_request: 0, reissue_reply: 0,
      pbb_header: headerBytes, pbb_entry: signed ? 224 : 80,
      redemption_payload: firstBytes.length + challenge.payload.length + responseBytes.length,
    },
  };
}

async function gvrfRequest(request) {
  const started = performance.now();
  const user = { publicKey: wire.value.decode(request.userKeyBytes), secret: BigInt(request.secret) };
  const context = timed(() => wire.publicContext.decode(request.contextBytes));
  assert.equal(context.value.epoch, request.epoch);
  const verify = timed(() => verifyBaselineIssuer(context.value.issuerPublic, { crs: baselineCrs }));
  assert.equal(verify.value, true, 'client rejected new issuer proof');
  const issuanceRequest = timed(() => wire.baselineIssueRequest.encode(user.publicKey));
  const issuing = performance.now();
  const reply = await rpc('issue', request, issuanceRequest.value);
  const issueRoundTripMs = performance.now() - issuing;
  const accept = timed(() => acceptBaselinePreToken(
    context.value.issuerPublic, user, wire.baselineIssueResponse.decode(reply),
  ));
  const x = hashScalar('GVRF-Control/tag', request.tag);
  const expanded = timed(() => expandBaseline(context.value.issuerPublic, accept.value, x));
  const preparedAt = performance.now();
  const redeemBytes = wire.baselineRedeem.encode({ x, token: expanded.value.token });
  const accepted = await rpc('redeem', request, redeemBytes);
  const completed = performance.now();
  assert.equal(accepted, true, 'valid GVRF client request was rejected');
  return {
    accepted, elapsed_ms: completed - started,
    client_prepare_ms: preparedAt - started, redemption_ms: completed - preparedAt,
    client_reader_open_ms: 0, reissued: true,
    reissue_timing_ms: {
      issuer_context_decode: context.ms, issuer_context_verify: verify.ms,
      request_encode: issuanceRequest.ms, issuer_roundtrip: issueRoundTripMs,
      client_accept: accept.ms, expand: expanded.ms,
    },
    bytes: {
      issuer_context_to_client: request.contextBytes.length,
      reissue_request: issuanceRequest.value.length, reissue_reply: reply.length,
      pbb_header: 0, pbb_entry: 0, redemption_payload: redeemBytes.length,
    },
  };
}

process.on('message', async message => {
  if (message.kind === 'rpc-result') {
    const request = pending.get(message.id);
    if (!request) return;
    pending.delete(message.id);
    if (message.error) request.reject(new Error(message.error));
    else request.resolve(message.value);
    return;
  }
  if (message.kind !== 'init' && message.kind !== 'request') {
    send({ id: message.id, kind: 'result', error: 'unknown client worker message kind' });
    return;
  }
  if (busy) {
    send({ id: message.id, kind: 'result', error: 'client worker can process only one request at a time' });
    return;
  }
  busy = true;
  try {
    let value;
    if (message.kind === 'init') value = initialize(message);
    else {
      assert.equal(initialized, true);
      value = await (isGvrf() ? gvrfRequest(message) : boardRequest(message));
    }
    send({ id: message.id, kind: 'result', value });
  } catch (error) {
    send({ id: message.id, kind: 'result', error: error.stack ?? error.message });
  } finally {
    busy = false;
  }
});

process.once('disconnect', () => {
  for (const request of pending.values()) request.reject(new Error('client worker parent disconnected'));
  pending.clear();
  activeReader?.close();
  activeReader = undefined;
});
