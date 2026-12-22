import { ViemChainReader } from "@hashdocket/proof-format";
import { parseWebConfig } from "./config";
import {
  NOT_FOUND_MESSAGE,
  RESULT_MESSAGES,
  formatTimestamp,
  issuerDomain,
  revocationReasonText,
  warningText,
  type ResultMessage,
} from "./messages";
import { docIdFromPath, runVerification, type Outcome, type ProofSource } from "./verifier";

function byId<T extends HTMLElement>(id: string, type: new () => T): T {
  const el = document.getElementById(id);
  if (!(el instanceof type)) throw new Error(`missing element #${id}`);
  return el;
}

const config = parseWebConfig(import.meta.env);
const reader = new ViemChainReader({
  endpoints: config.rpcEndpoints,
  minAgreement: config.minAgreement,
});

const form = byId("verify-form", HTMLFormElement);
const pdfInput = byId("pdf", HTMLInputElement);
const proofInput = byId("proof", HTMLInputElement);
const submit = byId("submit", HTMLButtonElement);
const hint = byId("doc-id-hint", HTMLParagraphElement);
const section = byId("result", HTMLElement);
const title = byId("result-title", HTMLHeadingElement);
const detail = byId("result-detail", HTMLParagraphElement);
const facts = byId("result-facts", HTMLDListElement);
const warnings = byId("result-warnings", HTMLUListElement);
const signatureOption = byId("signature-option", HTMLDivElement);
const checkSignature = byId("check-signature", HTMLInputElement);

signatureOption.hidden = config.padesValidatorUrl === null;

const pathDocId = docIdFromPath(window.location.pathname);
if (pathDocId !== null) {
  hint.hidden = false;
  hint.textContent = "Kode QR dikenali. Pilih berkas PDF yang ingin dicocokkan dengan dokumen ini.";
}

function addFact(term: string, value: string): void {
  const dt = document.createElement("dt");
  dt.textContent = term;
  const dd = document.createElement("dd");
  dd.textContent = value;
  facts.append(dt, dd);
}

function show(message: ResultMessage, outcome?: Outcome): void {
  section.hidden = false;
  section.dataset.tone = message.tone;
  title.textContent = message.title;
  detail.textContent = message.body;
  facts.replaceChildren();
  warnings.replaceChildren();
  if (outcome?.kind !== "result") return;
  const r = outcome.result;
  if (r.issuerDid !== undefined) {
    addFact("Penerbit", issuerDomain(r.issuerDid) ?? r.issuerDid);
    addFact("DID penerbit", r.issuerDid);
  }
  if (r.anchoredAt !== undefined) addFact("Dijangkarkan", formatTimestamp(r.anchoredAt));
  if (r.anchoredOn !== undefined) addFact("Jaringan", r.anchoredOn.join(", "));
  if (r.revocation !== undefined) {
    addFact("Dicabut", formatTimestamp(r.revocation.revokedAt));
    addFact("Alasan", revocationReasonText(r.revocation.reason));
  }
  for (const w of r.warnings) {
    const li = document.createElement("li");
    li.textContent = warningText(w);
    warnings.append(li);
  }
  section.focus();
}

async function readProofFile(): Promise<ProofSource | null> {
  const file = proofInput.files?.[0];
  if (file === undefined) {
    return pathDocId === null ? { kind: "docHash" } : { kind: "docId", docId: pathDocId };
  }
  try {
    return { kind: "file", json: JSON.parse(await file.text()) as unknown };
  } catch {
    return null;
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  void (async () => {
    const pdf = pdfInput.files?.[0];
    if (pdf === undefined) {
      show({ title: "Pilih berkas PDF", body: "Berkas PDF dokumen diperlukan.", tone: "warn" });
      pdfInput.focus();
      return;
    }
    const source = await readProofFile();
    if (source === null) {
      show(RESULT_MESSAGES.UNSUPPORTED_PROOF);
      return;
    }
    submit.disabled = true;
    submit.textContent = "Memeriksa...";
    try {
      const outcome = await runVerification({
        pdf: await pdf.arrayBuffer(),
        source,
        apiBaseUrl: config.apiBaseUrl,
        reader,
        signatureValidatorUrl: checkSignature.checked ? config.padesValidatorUrl : null,
      });
      if (outcome.kind === "not_found") show(NOT_FOUND_MESSAGE);
      else if (outcome.kind === "error") show(RESULT_MESSAGES.CHAIN_UNAVAILABLE);
      else show(RESULT_MESSAGES[outcome.result.code], outcome);
    } finally {
      submit.disabled = false;
      submit.textContent = "Verifikasi";
    }
  })();
});

section.tabIndex = -1;
