// An exponent model used only for dependency-free protocol tests. Its
// encodings reveal every discrete logarithm and provide no cryptography.
export function algebraTestBackend({ order, mod, toInteger, toBytes, digest }) {
  function pointType(size) {
    return class TestPoint {
      static BASE = new this(1n);
      static ZERO = new this(0n);

      constructor(exponent) {
        this.exponent = mod(exponent);
        Object.freeze(this);
      }

      static fromBytes(bytes) {
        if (bytes.length !== size || toInteger(bytes) >= order) {
          throw new RangeError('Invalid test point');
        }
        return new this(toInteger(bytes));
      }

      assertValidity() {}

      add(other) {
        return new this.constructor(this.exponent + other.exponent);
      }

      subtract(other) {
        return new this.constructor(this.exponent - other.exponent);
      }

      multiply(scalar) {
        return new this.constructor(this.exponent * scalar);
      }

      negate() {
        return new this.constructor(-this.exponent);
      }

      equals(other) {
        return other instanceof this.constructor && this.exponent === other.exponent;
      }

      toBytes() {
        return toBytes(this.exponent, size);
      }
    };
  }

  const Point1 = pointType(48);
  const Point2 = pointType(96);
  return {
    Point1,
    Point2,
    hashPoint(bytes, domain) {
      return new Point1(toInteger(digest(domain, bytes)));
    },
    pairBatch(pairs) {
      return mod(pairs.reduce((sum, [a, b]) => sum + a.exponent * b.exponent, 0n));
    },
    targetIdentity: 0n,
    targetEqual: (a, b) => a === b,
    targetToBytes: (value) => toBytes(value, 576),
    targetFromBytes(bytes) {
      const exponent = toInteger(bytes);
      if (exponent >= order) throw new RangeError('Invalid test target element');
      return exponent;
    },
  };
}
