import { TextDecoder } from 'node:util';
import {
  ORDER, encode, g1FromBytes, g1ToBytes, g2FromBytes, g2ToBytes, gtFromBytes, gtToBytes,
} from './crypto.mjs';

const SCALAR_BYTES = 32;
const NONCE_BYTES = 16;
const G1_BYTES = 48;
const G2_BYTES = 96;
const GT_BYTES = 576;
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_VALUE_DEPTH = 32;
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function check(condition, message) {
  if (!condition) throw new TypeError(message);
}

class Writer {
  #parts = [];

  fixed(bytes, size) {
    check(bytes instanceof Uint8Array && bytes.byteLength === size, `expected ${size} bytes`);
    this.#parts.push(Buffer.from(bytes));
  }

  uint32(number) {
    check(Number.isInteger(number) && number >= 0 && number <= 0xffffffff, 'invalid uint32');
    const bytes = Buffer.allocUnsafe(4);
    bytes.writeUInt32BE(number);
    this.fixed(bytes, bytes.length);
  }

  epoch(number) {
    check(Number.isSafeInteger(number) && number >= 1, 'invalid epoch');
    const bytes = Buffer.allocUnsafe(8);
    bytes.writeBigUInt64BE(BigInt(number));
    this.fixed(bytes, bytes.length);
  }

  bytes(bytes) {
    check(bytes instanceof Uint8Array, 'expected bytes');
    this.uint32(bytes.length);
    this.fixed(bytes, bytes.length);
  }

  scalar(number) {
    check(typeof number === 'bigint' && number >= 0n && number < ORDER, 'invalid scalar');
    this.fixed(Buffer.from(number.toString(16).padStart(SCALAR_BYTES * 2, '0'), 'hex'), SCALAR_BYTES);
  }

  finish() {
    const output = Buffer.concat(this.#parts);
    check(output.length <= MAX_MESSAGE_BYTES, 'wire message too large');
    return output;
  }
}

class Reader {
  #bytes;
  #offset = 0;

  constructor(input) {
    check(input instanceof Uint8Array && input.length <= MAX_MESSAGE_BYTES, 'invalid wire message');
    this.#bytes = Buffer.from(input);
  }

  remaining() {
    return this.#bytes.length - this.#offset;
  }

  fixed(size) {
    check(Number.isSafeInteger(size) && size >= 0 && size <= this.remaining(), 'truncated wire message');
    const bytes = this.#bytes.subarray(this.#offset, this.#offset + size);
    this.#offset += size;
    return bytes;
  }

  uint32() {
    return this.fixed(4).readUInt32BE();
  }

  epoch() {
    const number = Number(this.fixed(8).readBigUInt64BE());
    check(Number.isSafeInteger(number) && number >= 1, 'invalid epoch');
    return number;
  }

  bytes() {
    return this.fixed(this.uint32());
  }

  scalar() {
    return toScalar(this.fixed(SCALAR_BYTES));
  }
}

function toScalar(bytes) {
  check(bytes.length === SCALAR_BYTES, 'invalid scalar length');
  const number = BigInt(`0x${bytes.toString('hex')}`);
  check(number < ORDER, 'invalid scalar');
  return number;
}

function readCanonicalValue(reader, depth = 0) {
  check(depth < MAX_VALUE_DEPTH, 'canonical value nesting limit');
  const type = reader.fixed(1)[0];
  const bytes = reader.bytes();
  switch (type) {
    case 0:
      check(bytes.length === 0, 'invalid null');
      return null;
    case 1:
      return bytes;
    case 2: {
      const string = UTF8.decode(bytes);
      check(Buffer.from(string, 'utf8').equals(bytes), 'invalid string encoding');
      return string;
    }
    case 3:
      return toScalar(bytes);
    case 4: {
      check(bytes.length === 8, 'invalid number length');
      const number = Number(bytes.readBigUInt64BE());
      check(Number.isSafeInteger(number), 'invalid canonical number');
      return number;
    }
    case 5:
      return g1FromBytes(bytes);
    case 6:
      return g2FromBytes(bytes);
    case 7:
      return gtFromBytes(bytes);
    case 8: {
      const sequence = new Reader(bytes);
      const values = [];
      while (sequence.remaining() > 0) values.push(readCanonicalValue(sequence, depth + 1));
      return values;
    }
    case 9: {
      const sequence = new Reader(bytes);
      const object = Object.create(null);
      let previousKey = null;
      while (sequence.remaining() > 0) {
        const key = readCanonicalValue(sequence, depth + 1);
        check(typeof key === 'string' && (previousKey === null || previousKey < key), 'invalid object key order');
        object[key] = readCanonicalValue(sequence, depth + 1);
        previousKey = key;
      }
      return object;
    }
    case 10:
      check(bytes.length === 1 && (bytes[0] === 0 || bytes[0] === 1), 'invalid boolean');
      return bytes[0] === 1;
    default:
      throw new TypeError('unknown canonical value type');
  }
}

const value = Object.freeze({
  encode(data) {
    const encoded = encode(data);
    check(encoded.length <= MAX_MESSAGE_BYTES, 'canonical value too large');
    return encoded;
  },
  decode(input) {
    const reader = new Reader(input);
    const data = readCanonicalValue(reader);
    check(reader.remaining() === 0, 'trailing canonical data');
    return data;
  },
});

function codec(write, read) {
  return Object.freeze({
    encode(data) {
      const writer = new Writer();
      write(writer, data);
      return writer.finish();
    },
    decode(input, context) {
      const reader = new Reader(input);
      const data = read(reader, context);
      check(reader.remaining() === 0, 'trailing wire data');
      return data;
    },
  });
}

function tuple(items, length) {
  check(Array.isArray(items) && items.length === length &&
    Array.from({ length }, (_, index) => Object.hasOwn(items, index)).every(Boolean),
  `expected tuple of length ${length}`);
  return items;
}

function writeG1(writer, point) { writer.fixed(g1ToBytes(point), G1_BYTES); }
function writeG2(writer, point) { writer.fixed(g2ToBytes(point), G2_BYTES); }
function readG1(reader) { return g1FromBytes(reader.fixed(G1_BYTES)); }
function readG2(reader) { return g2FromBytes(reader.fixed(G2_BYTES)); }
function writeNonce(writer, nonce) { writer.fixed(nonce, NONCE_BYTES); }
function readNonce(reader) { return reader.fixed(NONCE_BYTES); }
function writeValue(writer, item) { writer.bytes(value.encode(item)); }
function readValue(reader) { return value.decode(reader.bytes()); }

function writePublicKey(writer, key) {
  for (const point of tuple(key, 3)) writeG1(writer, point);
}

function readPublicKey(reader) {
  return [readG1(reader), readG1(reader), readG1(reader)];
}

function writeSignature(writer, signature) {
  const [first, second, third] = tuple(signature, 3);
  writeG1(writer, first);
  writeG1(writer, second);
  writeG2(writer, third);
}

function readSignature(reader) {
  return [readG1(reader), readG1(reader), readG2(reader)];
}

function writeToken(writer, token, writeUpdate = writeG1) {
  writer.fixed(gtToBytes(token.serial), GT_BYTES);
  writeG2(writer, token.evalProof);
  writePublicKey(writer, token.randomizedKey);
  writeSignature(writer, token.signature);
  writeUpdate(writer, token.update);
  for (const point of [token.c1, token.c2, token.c3]) writeG1(writer, point);
}

function readToken(reader, readUpdate = readG1) {
  return {
    serial: gtFromBytes(reader.fixed(GT_BYTES)),
    evalProof: readG2(reader),
    randomizedKey: readPublicKey(reader),
    signature: readSignature(reader),
    update: readUpdate(reader),
    c1: readG1(reader),
    c2: readG1(reader),
    c3: readG1(reader),
  };
}

function writeBaselineRedemption(writer, redemption) {
  const { x, token } = redemption;
  writer.scalar(x);
  writer.fixed(gtToBytes(token.serial), GT_BYTES);
  writeG2(writer, token.evalProof);
  for (const point of tuple(token.randomizedKey, 2)) writeG1(writer, point);
  writeSignature(writer, token.signature);
}

function readBaselineRedemption(reader) {
  const x = reader.scalar();
  const token = {
    serial: gtFromBytes(reader.fixed(GT_BYTES)),
    evalProof: readG2(reader),
    randomizedKey: [readG1(reader), readG1(reader)],
    signature: readSignature(reader),
  };
  return { x, token };
}

function writePolicy(writer, tags) {
  check(Array.isArray(tags), 'expected a policy');
  writer.uint32(tags.length);
  let previous = null;
  for (const tag of tags) {
    check(typeof tag === 'string' && /^(?:[0-9a-f]{2})*$/.test(tag) &&
      (previous === null || previous < tag), 'policy must use sorted unique lowercase hex tags');
    writer.bytes(Buffer.from(tag, 'hex'));
    previous = tag;
  }
}

function readPolicy(reader) {
  const length = reader.uint32();
  check(length <= reader.remaining() / 4, 'truncated policy');
  const tags = [];
  let previous = null;
  for (let index = 0; index < length; index += 1) {
    const tag = reader.bytes().toString('hex');
    check(previous === null || previous < tag, 'noncanonical policy tag order');
    tags.push(tag);
    previous = tag;
  }
  return tags;
}

function writeFirst(writer, first, writeUpdate = writeG1) {
  writer.epoch(first.epoch);
  writePolicy(writer, first.policy);
  writer.bytes(first.tag);
  writeToken(writer, first.token, writeUpdate);
  writer.scalar(first.commitment);
}

function readFirst(reader, readUpdate = readG1) {
  return {
    epoch: reader.epoch(),
    policy: readPolicy(reader),
    tag: reader.bytes(),
    token: readToken(reader, readUpdate),
    commitment: reader.scalar(),
  };
}

function writeResponse(writer, response) {
  const [za, zr, ztau, salt] = tuple(response, 4);
  writer.scalar(za);
  writer.scalar(zr);
  writer.scalar(ztau);
  writeNonce(writer, salt);
}

function readResponse(reader) {
  return [reader.scalar(), reader.scalar(), reader.scalar(), readNonce(reader)];
}

function writeRecord(writer, record, signedAuthorization = false) {
  writeFirst(writer, { ...record.context, commitment: record.commitment },
    signedAuthorization ? writeSignature : writeG1);
  if (signedAuthorization) check(record.context.epochKey === null, 'signed authorization has no epoch key');
  else writeG2(writer, record.context.epochKey);
  writeNonce(writer, record.nonce);
  writeResponse(writer, record.response);
}

function readRecord(reader, publicContext, signedAuthorization = false) {
  check(publicContext?.issuerPublic && publicContext?.openerPublic, 'record requires pinned public context');
  const { epoch, policy, tag, token, commitment } = readFirst(reader, signedAuthorization ? readSignature : readG1);
  return {
    context: {
      issuerPublic: publicContext.issuerPublic,
      openerPublic: publicContext.openerPublic,
      epoch, epochKey: signedAuthorization ? null : readG2(reader), policy, tag, token,
    },
    commitment,
    nonce: readNonce(reader),
    response: readResponse(reader),
  };
}

export const wire = Object.freeze({
  value,
  publicContext: value,
  policy: codec(writePolicy, readPolicy),
  token: codec(writeToken, (reader) => readToken(reader)),
  signedToken: codec((writer, token) => writeToken(writer, token, writeSignature),
    (reader) => readToken(reader, readSignature)),
  issueRequest: codec((writer, request) => {
    const [challenge, response] = tuple(request.proof, 2);
    writePublicKey(writer, request.publicKey);
    writer.scalar(challenge);
    writer.scalar(response);
  }, (reader) => ({
    publicKey: readPublicKey(reader), proof: [reader.scalar(), reader.scalar()],
  })),
  issueResponse: codec(writeSignature, readSignature),
  baselineIssueRequest: codec((writer, key) => {
    for (const point of tuple(key, 2)) writeG1(writer, point);
  }, (reader) => [readG1(reader), readG1(reader)]),
  baselineIssueResponse: codec(writeSignature, readSignature),
  baselineRedeem: codec(writeBaselineRedemption, readBaselineRedemption),
  redeemFirst: codec(writeFirst, (reader) => readFirst(reader)),
  signedRedeemFirst: codec((writer, first) => writeFirst(writer, first, writeSignature),
    (reader) => readFirst(reader, readSignature)),
  redeemChallenge: codec(writeNonce, readNonce),
  redeemResponse: codec(writeResponse, readResponse),
  record: codec(writeRecord, readRecord),
  signedRecord: codec((writer, record) => writeRecord(writer, record, true),
    (reader, publicContext) => readRecord(reader, publicContext, true)),
  opened: codec((writer, opened) => {
    const [challenge, response] = tuple(opened.proof, 2);
    writePublicKey(writer, opened.userKey);
    writer.scalar(challenge);
    writer.scalar(response);
  }, (reader) => ({
    userKey: readPublicKey(reader), proof: [reader.scalar(), reader.scalar()],
  })),
  epochHeader: codec((writer, header) => {
    writer.epoch(header.epoch);
    writeG2(writer, header.epochKey);
    writeValue(writer, header.epochProof);
  }, (reader) => ({
    epoch: reader.epoch(), epochKey: readG2(reader), epochProof: readValue(reader),
  })),
  signedEpochHeader: codec((writer, header) => {
    check(header.epochKey === null, 'signed authorization has no epoch key');
    writer.epoch(header.epoch);
  }, (reader) => ({ epoch: reader.epoch(), epochKey: null })),
  boardEntry: codec((writer, entry) => {
    writer.fixed(entry.index, 32);
    writeG1(writer, entry.update);
  }, (reader) => ({
    index: reader.fixed(32), update: readG1(reader),
  })),
  signedBoardEntry: codec((writer, entry) => {
    writer.fixed(entry.index, 32);
    writeSignature(writer, entry.update);
  }, (reader) => ({
    index: reader.fixed(32), update: readSignature(reader),
  })),
});
