import { bytesToHex, type Hex } from "viem";
import {
  docIdFromBase64Url,
  verifyDocument,
  type ChainReader,
  type SignatureCheck,
  type VerificationResult,
} from "@hashdocket/proof-format";

export const SIGNATURE_INDETERMINATE = "signature validation was indeterminate";
export const SIGNATURE_SERVICE_UNAVAILABLE = "signature validation service was unavailable";

export interface SignatureVerdict {
  readonly check: SignatureCheck;
  readonly warning?: string;
}

export type ProofSource =
  | { readonly kind: "file"; readonly json: unknown }
  | { readonly kind: "docId"; readonly docId: Hex }
  | { readonly kind: "docHash" };

export type Outcome =
  | { readonly kind: "result"; readonly result: VerificationResult }
  | { readonly kind: "not_found" }
  | { readonly kind: "error"; readonly message: string };

export async function sha256Hex(data: ArrayBuffer): Promise<Hex> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

export function docIdFromPath(pathname: string): Hex | null {
  const match = /^\/d\/([A-Za-z0-9_-]{22})\/?$/.exec(pathname);
  if (match?.[1] === undefined) return null;
  try {
    return docIdFromBase64Url(match[1]);
  } catch {
    return null;
  }
}

export async function fetchProof(
  apiBaseUrl: string,
  key: { readonly docId: Hex } | { readonly docHash: Hex },
  fetcher: typeof fetch = fetch,
): Promise<unknown> {
  const path = "docId" in key ? `/v0/proofs/${key.docId}` : `/v0/proofs/by-hash/${key.docHash}`;
  const res = await fetcher(`${apiBaseUrl}${path}`, {
    headers: { accept: "application/json" },
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`proof service answered ${res.status}`);
  return (await res.json()) as unknown;
}

export async function checkSignature(
  validatorUrl: string,
  pdf: ArrayBuffer,
  fileHash: Hex,
  fetcher: typeof fetch = fetch,
): Promise<SignatureVerdict> {
  let body: unknown;
  try {
    const res = await fetcher(`${validatorUrl}/v0/validate`, {
      method: "POST",
      headers: { "content-type": "application/pdf", accept: "application/json" },
      body: pdf,
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (res.status === 422) return { check: "invalid" };
    if (!res.ok) return { check: "unchecked", warning: SIGNATURE_SERVICE_UNAVAILABLE };
    body = await res.json();
  } catch {
    return { check: "unchecked", warning: SIGNATURE_SERVICE_UNAVAILABLE };
  }
  const report = body as { docHash?: unknown; signatureCheck?: unknown };
  if (typeof report.docHash !== "string" || report.docHash.toLowerCase() !== fileHash) {
    return { check: "unchecked", warning: SIGNATURE_SERVICE_UNAVAILABLE };
  }
  switch (report.signatureCheck) {
    case "valid":
      return { check: "valid" };
    case "invalid":
      return { check: "invalid" };
    case "absent":
      return { check: "absent" };
    case "indeterminate":
      return { check: "unchecked", warning: SIGNATURE_INDETERMINATE };
    default:
      return { check: "unchecked", warning: SIGNATURE_SERVICE_UNAVAILABLE };
  }
}

export async function runVerification(params: {
  readonly pdf: ArrayBuffer;
  readonly source: ProofSource;
  readonly apiBaseUrl: string;
  readonly reader: ChainReader;
  readonly fetcher?: typeof fetch;
  readonly signatureValidatorUrl?: string | null;
}): Promise<Outcome> {
  const fileHash = await sha256Hex(params.pdf);
  let proof: unknown;
  try {
    if (params.source.kind === "file") proof = params.source.json;
    else if (params.source.kind === "docId") {
      proof = await fetchProof(params.apiBaseUrl, { docId: params.source.docId }, params.fetcher);
    } else {
      proof = await fetchProof(params.apiBaseUrl, { docHash: fileHash }, params.fetcher);
    }
  } catch (error) {
    return { kind: "error", message: error instanceof Error ? error.message : String(error) };
  }
  if (proof === null) return { kind: "not_found" };
  const verdict: SignatureVerdict =
    params.signatureValidatorUrl === undefined || params.signatureValidatorUrl === null
      ? { check: "unchecked" }
      : await checkSignature(params.signatureValidatorUrl, params.pdf, fileHash, params.fetcher);
  const result = await verifyDocument(
    { proof, fileHash, signatureCheck: verdict.check },
    params.reader,
  );
  if (verdict.warning === undefined) return { kind: "result", result };
  return { kind: "result", result: { ...result, warnings: [...result.warnings, verdict.warning] } };
}
