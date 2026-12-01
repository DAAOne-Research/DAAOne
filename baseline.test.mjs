import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  acceptBaselinePreToken, baselineInputScalar, createBaselineVerifier,
  encodeBaselineIssuanceReply, encodeBaselineIssuanceRequest, encodeBaselineRedemption,
  expandBaseline, judgeBaseline, keygenBaselineUser, setupBaseline, setupBaselineParameters, verifyBaselineIssuer,
  verifyBaselineToken,
} from './baseline.mjs';
import { G2, ORDER, gtEqual, mul } from './crypto.mjs';

test('the original GVRF signs, expands, verifies, judges, and enforces global policy and spent tokens', () => {
  const deployment = setupBaseline();
  const { issuer, issuerPublic } = deployment;
  assert.equal(verifyBaselineIssuer(issuerPublic), true);
  const wrongGroup = { ...issuerPublic, signingKey: [G2, G2] };
  assert.equal(verifyBaselineIssuer(wrongGroup, { crs: deployment.crs }), false);
  assert.equal(verifyBaselineIssuer(issuerPublic, { crs: setupBaselineParameters() }), false);

  const first = keygenBaselineUser();
  const other = keygenBaselineUser();
  const signature = issuer.issue(first.publicKey);
  const pre = acceptBaselinePreToken(issuerPublic, first, signature);
  assert.throws(() => acceptBaselinePreToken(issuerPublic, other, signature), /Invalid GVRF pre-token/);
  assert.equal(encodeBaselineIssuanceRequest(first.publicKey).length, 111);
  assert.equal(encodeBaselineIssuanceReply(signature).length, 212);

  const tag = Buffer.from('baseline-access-tag');
  const later = Buffer.from('another-access-tag');
  const x = baselineInputScalar(issuerPublic, tag);
  const { token, tau } = expandBaseline(issuerPublic, pre, tag);
  const repeated = expandBaseline(issuerPublic, pre, x).token;
  assert.equal(gtEqual(token.serial, repeated.serial), true);
  assert.equal(verifyBaselineToken(issuerPublic, x, token), true);
  assert.equal(verifyBaselineToken(issuerPublic, later, token), false);
  assert.equal(verifyBaselineToken(issuerPublic, tag, { ...token, evalProof: mul(token.evalProof, 2n) }), false);
  assert.equal(judgeBaseline(issuerPublic, first.publicKey, tag, token, tau), true);
  assert.equal(judgeBaseline(issuerPublic, other.publicKey, tag, token, tau), false);
  assert.throws(() => expandBaseline(issuerPublic, pre, ORDER - first.secret), /undefined/);
  assert.equal(encodeBaselineRedemption(issuerPublic, tag, token).length, 1047);

  const firstVerifier = createBaselineVerifier(deployment);
  const secondVerifier = createBaselineVerifier(deployment);
  issuer.publishPolicy([later]);
  assert.equal(firstVerifier.redeem(tag, token), false);
  issuer.publishPolicy([later, tag]);
  assert.equal(firstVerifier.redeem(tag, token), true);
  assert.equal(secondVerifier.redeem(tag, repeated), false);
  assert.equal(secondVerifier.redeem(later, expandBaseline(issuerPublic, pre, later).token), true);
});
