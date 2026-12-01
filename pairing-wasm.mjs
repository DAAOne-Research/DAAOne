const FP_BYTES = 48;
const FP2_BYTES = 2 * FP_BYTES;
const FP12_BYTES = 12 * FP_BYTES;
const G1_PROJECTIVE_BYTES = 3 * FP_BYTES;
const G2_PROJECTIVE_BYTES = 6 * FP_BYTES;
const MAX_VECTOR_MILLER_TERMS = 16;

function swapFp2Coefficients(bytes) {
  if (bytes.length !== FP12_BYTES) throw new RangeError('Expected a BLS12-381 target field encoding');
  const result = Buffer.alloc(FP12_BYTES);
  // mcl's ETH encoding uses c1,c0 for each Fp2. The protocol uses c0,c1.
  for (let i = 0; i < FP12_BYTES; i += 2 * FP_BYTES) {
    result.set(bytes.subarray(i + FP_BYTES, i + 2 * FP_BYTES), i);
    result.set(bytes.subarray(i, i + FP_BYTES), i + FP_BYTES);
  }
  return result;
}

// The caller supplies a BLS12-381 instance with Ethereum serialization and
// subgroup checks enabled for both source groups. Noble input points are
// validated by the caller before pairing or public-scalar multiplication.
export function loadPairingWasm(mcl) {
  if (!mcl) return null;

  const vectorMillerEnabled = process.env.DA2ONE_MILLER_VEC !== '0' &&
    typeof mcl.mod._mclBn_millerLoopVec === 'function';
  const decodedNativePoints = new WeakMap();

  const one = new mcl.Fp();
  one.setInt(1);
  function fp(coordinate) {
    const value = new mcl.Fp();
    value.setStr(coordinate.toString(16), 16);
    return value;
  }

  function fpCoordinate(coordinate) {
    return BigInt(`0x${coordinate.getStr(16)}`);
  }

  function fp2Coordinate(coordinate) {
    return Object.freeze({ c0: fpCoordinate(coordinate.get_a()), c1: fpCoordinate(coordinate.get_b()) });
  }

  function decodePoint(bytes, Point, size, coordinate) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== size) {
      throw new TypeError(`Expected exactly ${size} bytes`);
    }
    const native = new Point();
    native.deserialize(bytes);
    if (!Buffer.from(native.serialize()).equals(bytes)) throw new RangeError('Noncanonical point');
    if (native.isZero()) return { affine: null, native };
    native.normalize();
    const affine = Object.freeze({ x: coordinate(native.getX()), y: coordinate(native.getY()) });
    return { affine, native };
  }

  function convertG1(point) {
    const decoded = decodedNativePoints.get(point);
    if (decoded) return decoded;
    const value = new mcl.G1();
    if (point.is0()) return value;
    // G1's immutable coordinates have already passed the caller's validation.
    const { x, y } = point.toAffine();
    value.setX(fp(x));
    value.setY(fp(y));
    value.setZ(one);
    return value;
  }

  function convertG2(point) {
    const decoded = decodedNativePoints.get(point);
    if (decoded) return decoded;
    const value = new mcl.G2();
    const { x, y } = point.toAffine();
    // In affine form setStr avoids decompression and still checks the curve and
    // subgroup. Noble's G2 coordinates are nested objects, unlike its G1 scalars.
    const coordinates = [x.c0, x.c1, y.c0, y.c1].map((value) => value.toString(16));
    value.setStr(`1 ${coordinates.join(' ')}`, 16);
    return value;
  }

  function vectorMillerProduct(pairs) {
    const { mod } = mcl;
    const stack = mod.stackSave();
    const product = new mcl.GT();
    try {
      // The C API takes contiguous arrays of the library's native point types.
      // The count limit keeps stack use below 8 KiB for these input arrays and GT.
      const left = mod.stackAlloc(pairs.length * G1_PROJECTIVE_BYTES);
      const right = mod.stackAlloc(pairs.length * G2_PROJECTIVE_BYTES);
      const output = mod.stackAlloc(FP12_BYTES);
      for (const [index, [p, q]] of pairs.entries()) {
        p.copyToMem(left + index * G1_PROJECTIVE_BYTES);
        q.copyToMem(right + index * G2_PROJECTIVE_BYTES);
      }
      mod._mclBn_millerLoopVec(output, left, right, pairs.length);
      product.copyFromMem(output);
    } finally {
      mod.stackRestore(stack);
    }
    return product;
  }

  function pairProduct(pairs) {
    if (pairs.length === 0) {
      const identity = new mcl.GT();
      identity.setInt(1);
      return identity;
    }
    if (pairs.length === 1) {
      const [[left, right]] = pairs;
      return mcl.pairing(convertG1(left), convertG2(right));
    }

    const converted = new Map();
    function nativePoint(point, convert) {
      if (!converted.has(point)) converted.set(point, convert(point));
      return converted.get(point);
    }

    const nativePairs = pairs.map(([left, right]) => [nativePoint(left, convertG1), nativePoint(right, convertG2)]);
    if (vectorMillerEnabled && nativePairs.length <= MAX_VECTOR_MILLER_TERMS) {
      return mcl.finalExp(vectorMillerProduct(nativePairs));
    }

    let product = null;
    for (const [left, right] of nativePairs) {
      const term = mcl.millerLoop(left, right);
      product = product === null ? term : mcl.mul(product, term);
    }
    return mcl.finalExp(product);
  }

  return Object.freeze({
    vectorMillerEnabled,
    decodeG1: (bytes) => decodePoint(bytes, mcl.G1, FP_BYTES, fpCoordinate),
    decodeG2: (bytes) => decodePoint(bytes, mcl.G2, FP2_BYTES, fp2Coordinate),
    // Called after binding the native decoding to its immutable Noble point.
    rememberDecodedPoint: (point, native) => decodedNativePoints.set(point, native),
    copyDecodedG1(point) {
      const native = decodedNativePoints.get(point);
      return native instanceof mcl.G1 ? native.clone() : null;
    },
    pairProductIsOne: (pairs) => pairProduct(pairs).isOne(),
    // Each term contains a validated G1 point and a canonical public scalar.
    compressG1LinearCombinations(combinations) {
      const points = new Map();
      const scalars = new Map();
      const products = combinations.map((terms) => {
        if (terms.length === 0) return new mcl.G1();
        const bases = [];
        const exponents = [];
        for (const [point, scalar] of terms) {
          if (!points.has(point)) points.set(point, convertG1(point));
          if (!scalars.has(scalar)) {
            const value = new mcl.Fr();
            value.setStr(scalar.toString(16), 16);
            scalars.set(scalar, value);
          }
          bases.push(points.get(point));
          exponents.push(scalars.get(scalar));
        }
        return mcl.mulVec(bases, exponents);
      });
      mcl.normalizeVec(products);
      return products.map((point) => point.serialize());
    },
    pairProductBytes(pairs) {
      return swapFp2Coefficients(pairProduct(pairs).serialize());
    },
    targetBytesInSubgroup(protocolBytes) {
      const bytes = swapFp2Coefficients(protocolBytes);
      // mcl-wasm 2.6 exports this C API without a high-level GT.isValid wrapper.
      const pointer = mcl.mod.mclBnGT_malloc();
      if (!pointer) throw new Error('Could not allocate mcl target element');
      try {
        mcl.mod.mclBnGT_deserialize(pointer, bytes);
        return mcl.mod._mclBnGT_isValid(pointer) === 1;
      } finally {
        mcl.free(pointer);
      }
    },
  });
}
