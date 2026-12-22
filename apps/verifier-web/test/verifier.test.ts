import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { sha256, stringToBytes, type Hex } from "viem";
import {
  IssuerStatus,
  KeyStatus,
  docIdToBase64Url,
  parseProof,
  type ChainReader,
} from "@hashdocket/proof-format";
import { parseWebConfig } from "../src/config";
import { RESULT_MESSAGES, issuerDomain, revocationReasonText, warningText } from "../src/messages";
import {
  SIGNATURE_INDETERMINATE,
  SIGNATURE_SERVICE_UNAVAILABLE,
  docIdFromPath,
  runVerification,
  sha256Hex,
} from "../src/verifier";

const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../spec/vectors/v0.json"), "utf8"),
) as { superRoot: Hex; proofs: unknown[] };
const proof = parseProof(vectors.proofs[0]);
const pdfBytes = stringToBytes("isi pdf contoh 1");

const reader: ChainReader = {
  getAnchor: () => Promise.resolve({ superRoot: vectors.superRoot, timestamp: 1797897700n }),
  getIssuerStatus: () => Promise.resolve(IssuerStatus.Active),
  getKeyStatus: () => Promise.resolve(KeyStatus.Active),
  getRevocation: () => Promise.resolve(null),
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("verifier helpers", () => {
  it("hashes bytes with WebCrypto like viem", async () => {
    expect(await sha256Hex(pdfBytes.slice().buffer)).toBe(sha256(pdfBytes));
    expect(await sha256Hex(pdfBytes.slice().buffer)).toBe(proof.doc.docHash);
  });

  it("reads docId from the QR path", () => {
    const encoded = docIdToBase64Url(proof.doc.docId);
    expect(docIdFromPath(`/d/${encoded}`)).toBe(proof.doc.docId);
    expect(docIdFromPath("/d/short")).toBeNull();
    expect(docIdFromPath("/")).toBeNull();
  });

  it("covers every verification code with a message", () => {
    for (const m of Object.values(RESULT_MESSAGES)) expect(m.title.length).toBeGreaterThan(0);
    expect(revocationReasonText(2)).toBe("diganti dokumen baru");
    expect(issuerDomain("did:web:pelatihan.contoh.id")).toBe("pelatihan.contoh.id");
    expect(warningText("issuer is currently suspended")).toBe(
      "Penerbit saat ini sedang ditangguhkan.",
    );
  });
});

describe("runVerification", () => {
  it("verifies with a proof file", async () => {
    const outcome = await runVerification({
      pdf: pdfBytes.slice().buffer,
      source: { kind: "file", json: proof },
      apiBaseUrl: "https://api.example",
      reader,
    });
    expect(outcome.kind === "result" && outcome.result.code).toBe("ANCHOR_VALID");
  });

  it("fetches the proof by docId and reports a modified file", async () => {
    let requested = "";
    const fetcher = ((url: string) => {
      requested = url;
      return Promise.resolve(jsonResponse(200, proof));
    }) as typeof fetch;
    const outcome = await runVerification({
      pdf: stringToBytes("berkas lain").slice().buffer,
      source: { kind: "docId", docId: proof.doc.docId },
      apiBaseUrl: "https://api.example",
      reader,
      fetcher,
    });
    expect(requested).toBe(`https://api.example/v0/proofs/${proof.doc.docId}`);
    expect(outcome.kind === "result" && outcome.result.code).toBe("MODIFIED");
  });

  it("looks the proof up by file hash and reports not found", async () => {
    let requested = "";
    const fetcher = ((url: string) => {
      requested = url;
      return Promise.resolve(jsonResponse(404, { error: "not_found" }));
    }) as typeof fetch;
    const outcome = await runVerification({
      pdf: pdfBytes.slice().buffer,
      source: { kind: "docHash" },
      apiBaseUrl: "https://api.example",
      reader,
      fetcher,
    });
    expect(requested).toBe(`https://api.example/v0/proofs/by-hash/${proof.doc.docHash}`);
    expect(outcome.kind).toBe("not_found");
  });

  it("returns an error outcome when the proof service fails", async () => {
    const fetcher = (() => Promise.resolve(jsonResponse(500, {}))) as typeof fetch;
    const outcome = await runVerification({
      pdf: pdfBytes.slice().buffer,
      source: { kind: "docHash" },
      apiBaseUrl: "https://api.example",
      reader,
      fetcher,
    });
    expect(outcome.kind).toBe("error");
  });
});

describe("PAdES signature check", () => {
  const validatorUrl = "https://pades.example";

  function validatorFetcher(answer: (url: string, init?: RequestInit) => Response): typeof fetch {
    return ((url: string, init?: RequestInit) =>
      Promise.resolve(answer(url, init))) as typeof fetch;
  }

  async function verifyWith(fetcher: typeof fetch) {
    const outcome = await runVerification({
      pdf: pdfBytes.slice().buffer,
      source: { kind: "file", json: proof },
      apiBaseUrl: "https://api.example",
      reader,
      fetcher,
      signatureValidatorUrl: validatorUrl,
    });
    if (outcome.kind !== "result") throw new Error("expected a result");
    return outcome.result;
  }

  it("posts the PDF and reports VALID for a valid signature", async () => {
    let seen: { url: string; type: string | null } | undefined;
    const result = await verifyWith(
      validatorFetcher((url, init) => {
        seen = { url, type: new Headers(init?.headers).get("content-type") };
        return jsonResponse(200, { docHash: proof.doc.docHash, signatureCheck: "valid" });
      }),
    );
    expect(seen).toEqual({ url: `${validatorUrl}/v0/validate`, type: "application/pdf" });
    expect(result.code).toBe("VALID");
  });

  it("maps absent, invalid and indeterminate signatures", async () => {
    const answer = (signatureCheck: string) =>
      validatorFetcher(() => jsonResponse(200, { docHash: proof.doc.docHash, signatureCheck }));
    expect((await verifyWith(answer("absent"))).code).toBe("VALID_UNSIGNED");
    expect((await verifyWith(answer("invalid"))).code).toBe("SIGNATURE_INVALID");
    const indeterminate = await verifyWith(answer("indeterminate"));
    expect(indeterminate.code).toBe("ANCHOR_VALID");
    expect(indeterminate.warnings).toContain(SIGNATURE_INDETERMINATE);
    expect(warningText(SIGNATURE_INDETERMINATE)).toMatch(/belum dapat dipastikan/);
  });

  it("does not trust a report for another file or an unreachable service", async () => {
    const otherHash = await verifyWith(
      validatorFetcher(() =>
        jsonResponse(200, { docHash: `0x${"00".repeat(32)}`, signatureCheck: "valid" }),
      ),
    );
    expect(otherHash.code).toBe("ANCHOR_VALID");
    expect(otherHash.warnings).toContain(SIGNATURE_SERVICE_UNAVAILABLE);
    const down = await verifyWith(() => Promise.reject(new Error("offline")));
    expect(down.code).toBe("ANCHOR_VALID");
    expect(down.warnings).toContain(SIGNATURE_SERVICE_UNAVAILABLE);
  });
});

describe("parseWebConfig", () => {
  it("accepts a valid configuration and enforces endpoint quorum", () => {
    const config = parseWebConfig({
      VITE_API_BASE_URL: "https://api.example/",
      VITE_RPC_ENDPOINTS: '{"eip155:84532":["https://rpc-a.example","https://rpc-b.example"]}',
    });
    expect(config.apiBaseUrl).toBe("https://api.example");
    expect(config.minAgreement).toBe(2);
    expect(config.padesValidatorUrl).toBeNull();
    expect(
      parseWebConfig({
        VITE_API_BASE_URL: "https://api.example",
        VITE_RPC_ENDPOINTS: '{"eip155:84532":["https://rpc-a.example","https://rpc-b.example"]}',
        VITE_PADES_VALIDATOR_URL: "https://pades.example/",
      }).padesValidatorUrl,
    ).toBe("https://pades.example");
    expect(() =>
      parseWebConfig({
        VITE_API_BASE_URL: "https://api.example",
        VITE_RPC_ENDPOINTS: '{"eip155:84532":["https://rpc-a.example"]}',
      }),
    ).toThrow(/needs at least 2/);
    expect(() => parseWebConfig({ VITE_API_BASE_URL: "https://api.example" })).toThrow();
  });
});
