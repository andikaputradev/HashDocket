import QRCode from "qrcode";
import {
  ApiError,
  DOC_STATUSES,
  DOC_TYPES,
  IssuerClient,
  isApiKey,
  type DocStatus,
  type DocType,
  type DocumentSummary,
  type RevokeReason,
} from "./api";
import { parseDashboardConfig } from "./config";
import {
  DOC_TYPE_LABELS,
  REVOKE_REASONS,
  STATUS_LABELS,
  errorText,
  formatDateTime,
  isIssuedOn,
  isPdf,
  proofFileName,
  sha256Hex,
} from "./model";

function byId<T extends HTMLElement>(id: string, type: new () => T): T {
  const el = document.getElementById(id);
  if (!(el instanceof type)) throw new Error(`missing element #${id}`);
  return el;
}

const config = parseDashboardConfig(import.meta.env);

const notice = byId("notice", HTMLParagraphElement);
const session = byId("session", HTMLDivElement);
const issuerName = byId("issuer-name", HTMLSpanElement);
const loginView = byId("login-view", HTMLElement);
const appView = byId("app-view", HTMLDivElement);
const loginForm = byId("login-form", HTMLFormElement);
const apiKeyInput = byId("api-key", HTMLInputElement);
const reserveButton = byId("reserve", HTMLButtonElement);
const reservation = byId("reservation", HTMLDivElement);
const reservedId = byId("reserved-id", HTMLElement);
const reservedUrl = byId("reserved-url", HTMLElement);
const qrCanvas = byId("qr", HTMLCanvasElement);
const downloadQr = byId("download-qr", HTMLButtonElement);
const finalizeForm = byId("finalize-form", HTMLFormElement);
const finalDocId = byId("final-doc-id", HTMLSelectElement);
const finalPdf = byId("final-pdf", HTMLInputElement);
const finalType = byId("final-type", HTMLSelectElement);
const finalDate = byId("final-date", HTMLInputElement);
const finalLang = byId("final-lang", HTMLSelectElement);
const finalizeButton = byId("finalize", HTMLButtonElement);
const filterStatus = byId("filter-status", HTMLSelectElement);
const refreshButton = byId("refresh", HTMLButtonElement);
const docsBody = byId("docs-body", HTMLTableSectionElement);
const docsEmpty = byId("docs-empty", HTMLParagraphElement);
const loadMore = byId("load-more", HTMLButtonElement);
const revokeDialog = byId("revoke-dialog", HTMLDialogElement);
const revokeForm = byId("revoke-form", HTMLFormElement);
const revokeDocId = byId("revoke-doc-id", HTMLElement);
const revokeReason = byId("revoke-reason", HTMLSelectElement);
const revokeCancel = byId("revoke-cancel", HTMLButtonElement);
const revokeConfirm = byId("revoke-confirm", HTMLButtonElement);

let client: IssuerClient | null = null;
let nextCursor: string | null = null;
let revokeTarget: string | null = null;

function option(select: HTMLSelectElement, value: string, label: string): void {
  const el = document.createElement("option");
  el.value = value;
  el.textContent = label;
  select.append(el);
}

for (const t of DOC_TYPES) option(finalType, t, DOC_TYPE_LABELS[t]);
for (const s of DOC_STATUSES) option(filterStatus, s, STATUS_LABELS[s]);
for (const [code, label] of Object.entries(REVOKE_REASONS)) option(revokeReason, code, label);
finalDate.max = new Date().toISOString().slice(0, 10);

function say(message: string, tone: "ok" | "bad" = "ok"): void {
  notice.hidden = false;
  notice.dataset.tone = tone;
  notice.textContent = message;
}

function fail(error: unknown): void {
  if (error instanceof ApiError && error.status === 401) {
    logout();
    say("Sesi berakhir karena API key ditolak. Silakan masuk lagi.", "bad");
    return;
  }
  say(errorText(error), "bad");
}

async function busy(
  button: HTMLButtonElement,
  label: string,
  task: () => Promise<void>,
): Promise<void> {
  const original = button.textContent;
  button.disabled = true;
  button.textContent = label;
  try {
    await task();
  } catch (error) {
    fail(error);
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

function requireClient(): IssuerClient {
  if (client === null) throw new ApiError(401, "unauthorized");
  return client;
}

function logout(): void {
  client = null;
  nextCursor = null;
  apiKeyInput.value = "";
  docsBody.replaceChildren();
  finalDocId.replaceChildren();
  reservation.hidden = true;
  session.hidden = true;
  appView.hidden = true;
  loginView.hidden = false;
  apiKeyInput.focus();
}

function download(name: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.rel = "noopener";
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 1000);
}

function actionButton(
  label: string,
  onClick: () => void,
  className = "secondary",
): HTMLButtonElement {
  const b = document.createElement("button");
  b.type = "button";
  b.className = className;
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
}

function cell(text: string): HTMLTableCellElement {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

function renderRow(doc: DocumentSummary): HTMLTableRowElement {
  const tr = document.createElement("tr");
  const docType = typeof doc.meta?.docType === "string" ? doc.meta.docType : "";
  tr.append(
    cell(doc.docId),
    cell(docType in DOC_TYPE_LABELS ? DOC_TYPE_LABELS[docType as DocType] : ""),
    cell(STATUS_LABELS[doc.status]),
    cell(formatDateTime(doc.reservedAt)),
  );
  const actions = document.createElement("td");
  actions.className = "row-actions";
  if (doc.status === "anchored" || doc.status === "revoked") {
    actions.append(
      actionButton(`Unduh bukti`, () => {
        void downloadProof(doc.docId);
      }),
    );
  }
  if (doc.status === "anchored") {
    actions.append(
      actionButton(
        "Cabut",
        () => {
          openRevoke(doc.docId);
        },
        "danger",
      ),
    );
  }
  tr.append(actions);
  return tr;
}

async function loadDocuments(reset: boolean): Promise<void> {
  const api = requireClient();
  const status = filterStatus.value === "" ? undefined : (filterStatus.value as DocStatus);
  const page = await api.list({
    ...(status === undefined ? {} : { status }),
    ...(reset || nextCursor === null ? {} : { before: nextCursor }),
  });
  if (reset) docsBody.replaceChildren();
  for (const doc of page.items) docsBody.append(renderRow(doc));
  nextCursor = page.next;
  loadMore.hidden = nextCursor === null;
  docsEmpty.hidden = docsBody.childElementCount > 0;
}

async function loadReserved(): Promise<void> {
  const page = await requireClient().list({ status: "reserved", limit: 200 });
  finalDocId.replaceChildren();
  if (page.items.length === 0) option(finalDocId, "", "Tidak ada nomor yang menunggu");
  for (const doc of page.items)
    option(finalDocId, doc.docId, `${doc.docId} (${formatDateTime(doc.reservedAt)})`);
}

async function downloadProof(docId: string): Promise<void> {
  try {
    const detail = await requireClient().get(docId);
    if (detail.proof === null || detail.proof === undefined) {
      say("Bukti belum tersedia untuk dokumen ini.", "bad");
      return;
    }
    download(
      proofFileName(docId),
      new Blob([JSON.stringify(detail.proof, null, 2)], { type: "application/json" }),
    );
  } catch (error) {
    fail(error);
  }
}

function openRevoke(docId: string): void {
  revokeTarget = docId;
  revokeDocId.textContent = docId;
  revokeReason.value = "1";
  revokeDialog.showModal();
  revokeCancel.focus();
}

loginForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const key = apiKeyInput.value.trim();
  if (!isApiKey(key)) {
    say("Format API key tidak dikenali.", "bad");
    apiKeyInput.focus();
    return;
  }
  void (async () => {
    try {
      const candidate = new IssuerClient(config.apiBaseUrl, key);
      const me = await candidate.me();
      client = candidate;
      apiKeyInput.value = "";
      issuerName.textContent = `${me.displayName} (${me.did})`;
      session.hidden = false;
      loginView.hidden = true;
      appView.hidden = false;
      notice.hidden = true;
      await Promise.all([loadDocuments(true), loadReserved()]);
    } catch (error) {
      client = null;
      say(errorText(error), "bad");
    }
  })();
});

byId("logout", HTMLButtonElement).addEventListener("click", () => {
  logout();
  say("Anda sudah keluar.");
});

reserveButton.addEventListener("click", () => {
  void busy(reserveButton, "Memesan...", async () => {
    const r = await requireClient().reserve();
    reservedId.textContent = r.docId;
    reservedUrl.textContent = r.verifyUrl;
    await QRCode.toCanvas(qrCanvas, r.verifyUrl, {
      errorCorrectionLevel: "M",
      margin: 2,
      width: 232,
    });
    qrCanvas.dataset.docId = r.docId;
    reservation.hidden = false;
    await loadReserved();
    finalDocId.value = r.docId;
    await loadDocuments(true);
    say(`Nomor dokumen ${r.docId} sudah dipesan.`);
  });
});

downloadQr.addEventListener("click", () => {
  qrCanvas.toBlob((blob) => {
    if (blob !== null) download(`${qrCanvas.dataset.docId ?? "qr"}.png`, blob);
  }, "image/png");
});

finalizeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void busy(finalizeButton, "Mendaftarkan...", async () => {
    const docId = finalDocId.value;
    const file = finalPdf.files?.[0];
    if (docId === "") {
      say("Pesan nomor dokumen terlebih dahulu.", "bad");
      return;
    }
    if (file === undefined) {
      say("Pilih PDF final.", "bad");
      return;
    }
    if (!isIssuedOn(finalDate.value)) {
      say("Tanggal terbit tidak valid.", "bad");
      return;
    }
    const bytes = await file.arrayBuffer();
    if (!isPdf(bytes)) {
      say("Berkas yang dipilih bukan PDF.", "bad");
      return;
    }
    const docHash = await sha256Hex(bytes);
    await requireClient().finalize(docId, docHash, {
      docType: finalType.value as DocType,
      issuedOn: finalDate.value,
      lang: finalLang.value === "en" ? "en" : "id",
    });
    finalizeForm.reset();
    await Promise.all([loadReserved(), loadDocuments(true)]);
    say(`PDF untuk ${docId} terdaftar dan menunggu batch berikutnya.`);
  });
});

filterStatus.addEventListener("change", () => {
  void busy(refreshButton, "Memuat...", () => loadDocuments(true));
});
refreshButton.addEventListener("click", () => {
  void busy(refreshButton, "Memuat...", () => loadDocuments(true));
});
loadMore.addEventListener("click", () => {
  void busy(loadMore, "Memuat...", () => loadDocuments(false));
});

revokeCancel.addEventListener("click", () => {
  revokeDialog.close();
});

revokeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const target = revokeTarget;
  if (target === null) return;
  const reason = Number(revokeReason.value) as RevokeReason;
  void busy(revokeConfirm, "Mengirim...", async () => {
    await requireClient().revoke(target, reason);
    revokeDialog.close();
    revokeTarget = null;
    await loadDocuments(true);
    say(`Dokumen ${target} sudah dicabut.`);
  });
});
