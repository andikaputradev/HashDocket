import { describe, expect, it } from "vitest";
import * as fc from "fast-check";
import { bytesToHex } from "viem";
import { canonicalJson, docIdFromBase64Url, docIdToBase64Url } from "../src/index.js";

describe("canonicalJson", () => {
  it("sorts keys and removes whitespace", () => {
    expect(canonicalJson({ b: 1, a: [true, null, "x"], c: { z: 1, y: 2 } })).toBe(
      '{"a":[true,null,"x"],"b":1,"c":{"y":2,"z":1}}',
    );
  });

  it("rejects non-finite numbers", () => {
    expect(() => canonicalJson({ a: Number.NaN })).toThrow(TypeError);
  });

  it("is stable under key reordering", async () => {
    await fc.assert(
      fc.property(fc.dictionary(fc.string(), fc.integer()), (obj) => {
        const reversed = Object.fromEntries(Object.entries(obj).reverse());
        return canonicalJson(obj) === canonicalJson(reversed);
      }),
    );
  });
});

describe("docId base64url", () => {
  it("round-trips any 16-byte value", async () => {
    await fc.assert(
      fc.property(fc.uint8Array({ minLength: 16, maxLength: 16 }), (bytes) => {
        const hex = bytesToHex(bytes);
        const encoded = docIdToBase64Url(hex);
        return encoded.length === 22 && docIdFromBase64Url(encoded) === hex;
      }),
    );
  });

  it("rejects malformed identifiers", () => {
    expect(() => docIdFromBase64Url("short")).toThrow(RangeError);
    expect(() => docIdFromBase64Url("+".repeat(22))).toThrow(RangeError);
  });
});
