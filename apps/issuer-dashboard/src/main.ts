import QRCode from "qrcode";
import {
  ApiError,
  DOC_STATUSES,
  DOC_TYPES,
  IssuerClient,
  STAFF_ROLES,
  inviteFromHash,
  type DocStatus,
  type DocType,
  type DocumentSummary,
  type KeyAlert,
  type Me,
  type RevokeReason,
  type StaffMember,
  type StaffRole,
} from "./api";
import { parseDashboardConfig } from "./config";
import {
  ACTION_LABELS,
  DOC_TYPE_LABELS,
  REVOKE_REASONS,
  ROLE_LABELS,
  STATUS_LABELS,
  actorText,
  errorText,
  formatDateTime,
  keyAlertText,
  shortAddress,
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
const client = new IssuerClient(config.apiBaseUrl);

const notice = byId("notice", HTMLParagraphElement);
const session = byId("session", HTMLDivElement);
const sessionName = byId("session-name", HTMLSpanElement);
const loginView = byId("login-view", HTMLElement);
const enrollView = byId("enroll-view", HTMLElement);
const enrollText = byId("enroll-text", HTMLParagraphElement);
const enrollButton = byId("enroll", HTMLButtonElement);
const signInButton = byId("sign-in", HTMLButtonElement);
const appView = byId("app-view", HTMLDivElement);
const issueSection = byId("issue-section", HTMLElement);
const staffSection = byId("staff-section", HTMLElement);
const auditSection = byId("audit-section", HTMLElement);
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
const inviteForm = byId("invite-form", HTMLFormElement);
const inviteName = byId("invite-name", HTMLInputElement);
const inviteRole = byId("invite-role", HTMLSelectElement);
const inviteButton = byId("invite", HTMLButtonElement);
const inviteResult = byId("invite-result", HTMLDivElement);
const inviteUrl = byId("invite-url", HTMLInputElement);
const inviteExpires = byId("invite-expires", HTMLElement);
const copyInvite = byId("copy-invite", HTMLButtonElement);
const staffBody = byId("staff-body", HTMLTableSectionElement);
const auditBody = byId("audit-body", HTMLTableSectionElement);
const auditMore = byId("audit-more", HTMLButtonElement);
const keyAlertsSection = byId("key-alerts", HTMLElement);
const keyAlertsList = byId("key-alerts-list", HTMLUListElement);
const keyAlertsHelp = byId("key-alerts-help", HTMLParagraphElement);
const revokeDialog = byId("revoke-dialog", HTMLDialogElement);
const revokeForm = byId("revoke-form", HTMLFormElement);
const revokeDocId = byId("revoke-doc-id", HTMLElement);
const revokeReason = byId("revoke-reason", HTMLSelectElement);
const revokeCancel = byId("revoke-cancel", HTMLButtonElement);
const revokeConfirm = byId("revoke-confirm", HTMLButtonElement);

let me: Me | null = null;
let keyAlertTimer: ReturnType<typeof setInterval> | null = null;
let nextCursor: string | null = null;
let auditCursor: string | null = null;
let revokeTarget: string | null = null;
let pendingInvite: string | null = inviteFromHash(window.location.hash);
if (pendingInvite !== null) history.replaceState(null, "", window.location.pathname);

function option(select: HTMLSelectElement, value: string, label: string): void {
  const el = document.createElement("option");
  el.value = value;
  el.textContent = label;
  select.append(el);
}

for (const t of DOC_TYPES) option(finalType, t, DOC_TYPE_LABELS[t]);
for (const s of DOC_STATUSES) option(filterStatus, s, STATUS_LABELS[s]);
for (const [code, label] of Object.entries(REVOKE_REASONS)) option(revokeReason, code, label);
for (const r of STAFF_ROLES) option(inviteRole, r, ROLE_LABELS[r]);
inviteRole.value = "operator";
finalDate.max = new Date().toISOString().slice(0, 10);

function say(message: string, tone: "ok" | "bad" = "ok"): void {
  notice.hidden = false;
  notice.dataset.tone = tone;
  notice.textContent = message;
}

function role(): StaffRole | null {
  return me?.staff.role ?? null;
}

function showSignedOut(): void {
  me = null;
  nextCursor = null;
  auditCursor = null;
  for (const body of [docsBody, staffBody, auditBody]) body.replaceChildren();
  keyAlertsList.replaceChildren();
  keyAlertsSection.hidden = true;
  if (keyAlertTimer !== null) clearInterval(keyAlertTimer);
  keyAlertTimer = null;
  finalDocId.replaceChildren();
  reservation.hidden = true;
  inviteResult.hidden = true;
  session.hidden = true;
  appView.hidden = true;
  enrollView.hidden = true;
  loginView.hidden = false;
}

function fail(error: unknown): void {
  if (error instanceof ApiError && error.status === 401 && me !== null) {
    showSignedOut();
    say("Sesi berakhir. Silakan masuk lagi dengan passkey.", "bad");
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

function renderDocument(doc: DocumentSummary): HTMLTableRowElement {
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
      actionButton("Unduh bukti", () => {
        void downloadProof(doc.docId);
      }),
    );
  }
  if (doc.status === "anchored" && role() === "admin") {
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

function renderStaff(member: StaffMember): HTMLTableRowElement {
  const tr = document.createElement("tr");
  tr.append(
    cell(member.displayName),
    cell(ROLE_LABELS[member.role]),
    cell(String(member.passkeys)),
    cell(member.active ? (member.passkeys > 0 ? "Aktif" : "Menunggu aktivasi") : "Nonaktif"),
  );
  const actions = document.createElement("td");
  actions.className = "row-actions";
  if (member.active && member.id !== me?.staff.id) {
    actions.append(
      actionButton("Undang ulang", () => {
        void busy(refreshButton, "Memuat...", async () => {
          const invite = await client.reinvite(member.id);
          showInvite(invite.inviteUrl, invite.expiresAt);
          await loadAudit(true);
        });
      }),
      actionButton(
        "Nonaktifkan",
        () => {
          if (
            !window.confirm(
              `Nonaktifkan ${member.displayName}? Sesi dan passkey-nya tidak bisa dipakai lagi.`,
            )
          )
            return;
          void busy(refreshButton, "Memuat...", async () => {
            await client.deactivate(member.id);
            await Promise.all([loadStaff(), loadAudit(true)]);
            say(`${member.displayName} sudah dinonaktifkan.`);
          });
        },
        "danger",
      ),
    );
  }
  tr.append(actions);
  return tr;
}

function showInvite(url: string, expiresAt: string): void {
  inviteUrl.value = url;
  inviteExpires.textContent = formatDateTime(expiresAt);
  inviteResult.hidden = false;
}

async function loadDocuments(reset: boolean): Promise<void> {
  const status = filterStatus.value === "" ? undefined : (filterStatus.value as DocStatus);
  const page = await client.list({
    ...(status === undefined ? {} : { status }),
    ...(reset || nextCursor === null ? {} : { before: nextCursor }),
  });
  if (reset) docsBody.replaceChildren();
  for (const doc of page.items) docsBody.append(renderDocument(doc));
  nextCursor = page.next;
  loadMore.hidden = nextCursor === null;
  docsEmpty.hidden = docsBody.childElementCount > 0;
}

async function loadReserved(): Promise<void> {
  const page = await client.list({ status: "reserved", limit: 200 });
  finalDocId.replaceChildren();
  if (page.items.length === 0) option(finalDocId, "", "Tidak ada nomor yang menunggu");
  for (const doc of page.items) {
    option(finalDocId, doc.docId, `${doc.docId} (${formatDateTime(doc.reservedAt)})`);
  }
}

async function loadStaff(): Promise<void> {
  const members = await client.staff();
  staffBody.replaceChildren(...members.map(renderStaff));
}

async function loadAudit(reset: boolean): Promise<void> {
  const page = await client.audit(reset || auditCursor === null ? undefined : auditCursor);
  if (reset) auditBody.replaceChildren();
  for (const a of page.items) {
    const tr = document.createElement("tr");
    tr.append(
      cell(formatDateTime(a.at)),
      cell(actorText(a.actorKind, a.staffName)),
      cell(ACTION_LABELS[a.action] ?? a.action),
      cell(a.docId ?? ""),
    );
    auditBody.append(tr);
  }
  auditCursor = page.next;
  auditMore.hidden = auditCursor === null;
}

function renderKeyAlert(alert: KeyAlert, now: number): HTMLLIElement {
  const item = document.createElement("li");
  const text = document.createElement("p");
  text.textContent = keyAlertText(alert, now);
  item.append(text);
  if (role() !== "admin") return item;
  const actions = document.createElement("div");
  actions.className = "actions";
  const short = shortAddress(alert.signer);
  if (alert.state === "pending" || alert.state === "blocked") {
    const reject = document.createElement("button");
    reject.type = "button";
    reject.className = alert.state === "pending" ? "danger" : "secondary";
    reject.textContent = alert.state === "pending" ? `Tolak kunci ${short}` : "Tutup peringatan";
    reject.addEventListener("click", () => {
      if (
        alert.state === "pending" &&
        !window.confirm(
          `Tolak kunci ${alert.signer}? Kunci ini tidak akan pernah dapat dipakai untuk lembaga Anda, dan penolakan tidak dapat dibatalkan.`,
        )
      ) {
        return;
      }
      void busy(reject, "Memproses...", async () => {
        await client.rejectKey(alert.signer);
        say(`Kunci ${short} sudah ditolak di blockchain.`);
        await loadKeyAlerts();
        await loadAudit(true);
      });
    });
    actions.append(reject);
  }
  if (alert.state !== "blocked") {
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.className = "secondary";
    dismiss.textContent = "Ini kunci kami";
    dismiss.addEventListener("click", () => {
      if (
        !window.confirm(
          `Pastikan ${alert.signer} benar kunci baru lembaga Anda, misalnya dari rencana rotasi kunci. Bila Anda tidak yakin, pilih Batal dan tanyakan ke operator.`,
        )
      ) {
        return;
      }
      void busy(dismiss, "Memproses...", async () => {
        await client.dismissKeyAlert(alert.signer);
        say(`Kunci ${short} ditandai sebagai milik lembaga.`);
        await loadKeyAlerts();
        await loadAudit(true);
      });
    });
    actions.append(dismiss);
  }
  item.append(actions);
  return item;
}

async function loadKeyAlerts(): Promise<void> {
  const { now, alerts } = await client.keyAlerts();
  keyAlertsList.replaceChildren(...alerts.map((a) => renderKeyAlert(a, now)));
  keyAlertsSection.hidden = alerts.length === 0;
  keyAlertsHelp.hidden = alerts.length === 0 || role() === "admin";
}

async function enterApp(current: Me): Promise<void> {
  me = current;
  sessionName.textContent = `${current.staff.displayName} (${ROLE_LABELS[current.staff.role]}), ${current.issuer.displayName}`;
  session.hidden = false;
  loginView.hidden = true;
  enrollView.hidden = true;
  appView.hidden = false;
  const r = current.staff.role;
  issueSection.hidden = r === "viewer";
  staffSection.hidden = r !== "admin";
  auditSection.hidden = r !== "admin";
  const loads: Promise<void>[] = [loadDocuments(true), loadKeyAlerts()];
  if (keyAlertTimer !== null) clearInterval(keyAlertTimer);
  keyAlertTimer = setInterval(() => {
    loadKeyAlerts().catch(fail);
  }, 60_000);
  if (r !== "viewer") loads.push(loadReserved());
  if (r === "admin") loads.push(loadStaff(), loadAudit(true));
  await Promise.all(loads);
}

async function downloadProof(docId: string): Promise<void> {
  try {
    const detail = await client.get(docId);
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

async function start(): Promise<void> {
  if (pendingInvite !== null) {
    try {
      const invitation = await client.invitation(pendingInvite);
      enrollText.textContent = `Undangan untuk ${invitation.displayName} di ${invitation.issuer}.`;
      enrollView.hidden = false;
      enrollButton.focus();
      return;
    } catch (error) {
      pendingInvite = null;
      say(errorText(error), "bad");
    }
  }
  try {
    await enterApp(await client.me());
  } catch {
    showSignedOut();
  }
}

signInButton.addEventListener("click", () => {
  void busy(signInButton, "Menunggu passkey...", async () => {
    await enterApp(await client.signIn());
    notice.hidden = true;
  });
});

enrollButton.addEventListener("click", () => {
  const token = pendingInvite;
  if (token === null) return;
  void busy(enrollButton, "Menunggu passkey...", async () => {
    const current = await client.enroll(token);
    pendingInvite = null;
    await enterApp(current);
    say("Passkey terdaftar. Gunakan passkey ini untuk masuk berikutnya.");
  });
});

byId("logout", HTMLButtonElement).addEventListener("click", () => {
  void (async () => {
    try {
      await client.signOut();
    } finally {
      showSignedOut();
      say("Anda sudah keluar.");
    }
  })();
});

reserveButton.addEventListener("click", () => {
  void busy(reserveButton, "Memesan...", async () => {
    const r = await client.reserve();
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
    await client.finalize(docId, docHash, {
      docType: finalType.value as DocType,
      issuedOn: finalDate.value,
      lang: finalLang.value === "en" ? "en" : "id",
    });
    finalizeForm.reset();
    await Promise.all([loadReserved(), loadDocuments(true)]);
    say(`PDF untuk ${docId} terdaftar dan menunggu batch berikutnya.`);
  });
});

inviteForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const name = inviteName.value.trim();
  if (name.length === 0) {
    say("Isi nama staf.", "bad");
    inviteName.focus();
    return;
  }
  void busy(inviteButton, "Mengundang...", async () => {
    const created = await client.inviteStaff(name, inviteRole.value as StaffRole);
    showInvite(created.inviteUrl, created.expiresAt);
    inviteForm.reset();
    inviteRole.value = "operator";
    await Promise.all([loadStaff(), loadAudit(true)]);
    say(`${created.staff.displayName} diundang sebagai ${ROLE_LABELS[created.staff.role]}.`);
  });
});

copyInvite.addEventListener("click", () => {
  void navigator.clipboard.writeText(inviteUrl.value).then(
    () => {
      say("Tautan undangan disalin.");
    },
    () => {
      inviteUrl.select();
      say("Salin tautan secara manual dari kotak di atas.", "bad");
    },
  );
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
auditMore.addEventListener("click", () => {
  void busy(auditMore, "Memuat...", () => loadAudit(false));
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
    await client.revoke(target, reason);
    revokeDialog.close();
    revokeTarget = null;
    await Promise.all([loadDocuments(true), loadAudit(true)]);
    say(`Dokumen ${target} sudah dicabut.`);
  });
});

void start();
