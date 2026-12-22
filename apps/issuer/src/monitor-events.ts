import { keccak256, stringToBytes, zeroHash, type Address, type Hex } from "viem";

export type Severity = "info" | "warning" | "critical";
export type ContractName = "IssuerRegistry" | "AnchorRegistry" | "RevocationRegistry";

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  info: 0,
  warning: 1,
  critical: 2,
};

const ACCESS_EVENTS = [
  {
    type: "event",
    name: "RoleGranted",
    inputs: [
      { name: "role", type: "bytes32", indexed: true },
      { name: "account", type: "address", indexed: true },
      { name: "sender", type: "address", indexed: true },
    ],
  },
  {
    type: "event",
    name: "RoleRevoked",
    inputs: [
      { name: "role", type: "bytes32", indexed: true },
      { name: "account", type: "address", indexed: true },
      { name: "sender", type: "address", indexed: true },
    ],
  },
  {
    type: "event",
    name: "RoleAdminChanged",
    inputs: [
      { name: "role", type: "bytes32", indexed: true },
      { name: "previousAdminRole", type: "bytes32", indexed: true },
      { name: "newAdminRole", type: "bytes32", indexed: true },
    ],
  },
  {
    type: "event",
    name: "DefaultAdminTransferScheduled",
    inputs: [
      { name: "newAdmin", type: "address", indexed: true },
      { name: "acceptSchedule", type: "uint48", indexed: false },
    ],
  },
  { type: "event", name: "DefaultAdminTransferCanceled", inputs: [] },
  {
    type: "event",
    name: "DefaultAdminDelayChangeScheduled",
    inputs: [
      { name: "newDelay", type: "uint48", indexed: false },
      { name: "effectSchedule", type: "uint48", indexed: false },
    ],
  },
  { type: "event", name: "DefaultAdminDelayChangeCanceled", inputs: [] },
] as const;

export const MONITOR_EVENTS = [
  ...ACCESS_EVENTS,
  {
    type: "event",
    name: "IssuerRegistered",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "kybHash", type: "bytes32", indexed: false },
    ],
  },
  {
    type: "event",
    name: "IssuerStatusChanged",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "status", type: "uint8", indexed: false },
    ],
  },
  {
    type: "event",
    name: "KeyAdded",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "signer", type: "address", indexed: true },
      { name: "validFrom", type: "uint64", indexed: false },
    ],
  },
  {
    type: "event",
    name: "KeyRetired",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "signer", type: "address", indexed: true },
      { name: "validUntil", type: "uint64", indexed: false },
    ],
  },
  {
    type: "event",
    name: "KeyCompromised",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "signer", type: "address", indexed: true },
      { name: "compromisedAt", type: "uint64", indexed: false },
    ],
  },
  {
    type: "event",
    name: "KeyRejected",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "signer", type: "address", indexed: true },
      { name: "approver", type: "address", indexed: true },
    ],
  },
  {
    type: "event",
    name: "Paused",
    inputs: [{ name: "account", type: "address", indexed: false }],
  },
  {
    type: "event",
    name: "Unpaused",
    inputs: [{ name: "account", type: "address", indexed: false }],
  },
  {
    type: "event",
    name: "Anchored",
    inputs: [
      { name: "batchId", type: "uint64", indexed: true },
      { name: "superRoot", type: "bytes32", indexed: true },
      { name: "statusListHash", type: "bytes32", indexed: false },
      { name: "timestamp", type: "uint64", indexed: false },
    ],
  },
  {
    type: "event",
    name: "Revoked",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "leaf", type: "bytes32", indexed: true },
      { name: "reason", type: "uint8", indexed: false },
      { name: "revoker", type: "address", indexed: false },
      { name: "revokedAt", type: "uint64", indexed: false },
    ],
  },
] as const;

const ROLE_NAMES: ReadonlyMap<Hex, string> = new Map([
  [zeroHash, "DEFAULT_ADMIN_ROLE"],
  ...["GOVERNOR_ROLE", "GUARDIAN_ROLE", "RELAYER_ROLE", "PAUSER_ROLE"].map(
    (name) => [keccak256(stringToBytes(name)), name] as [Hex, string],
  ),
]);

export function roleName(role: Hex): string {
  return ROLE_NAMES.get(role.toLowerCase() as Hex) ?? role;
}

const ISSUER_STATUS = ["None", "Active", "Suspended", "Revoked"] as const;

export interface ChainLog {
  readonly address: Address;
  readonly eventName: string;
  readonly args: Readonly<Record<string, unknown>>;
  readonly blockNumber: bigint;
  readonly logIndex: number;
  readonly txHash: Hex;
}

export interface ClassifyContext {
  readonly contractName: ContractName;
  readonly knownRoot: (root: Hex) => Promise<boolean>;
  readonly knownRevocationTx: (txHash: Hex) => Promise<boolean>;
}

export interface Classified {
  readonly severity: Severity;
  readonly summary: string;
}

function text(value: unknown): string {
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string") return value;
  if (typeof value === "number") return String(value);
  return JSON.stringify(value);
}

export async function classify(log: ChainLog, ctx: ClassifyContext): Promise<Classified> {
  const a = log.args;
  const on = ctx.contractName;
  switch (log.eventName) {
    case "RoleGranted":
      return {
        severity: "critical",
        summary: `Peran ${roleName(a.role as Hex)} diberikan ke ${text(a.account)} di ${on} oleh ${text(a.sender)}.`,
      };
    case "RoleRevoked":
      return {
        severity: "critical",
        summary: `Peran ${roleName(a.role as Hex)} dicabut dari ${text(a.account)} di ${on} oleh ${text(a.sender)}.`,
      };
    case "RoleAdminChanged":
      return {
        severity: "critical",
        summary: `Pengelola peran ${roleName(a.role as Hex)} di ${on} diganti menjadi ${roleName(a.newAdminRole as Hex)}.`,
      };
    case "DefaultAdminTransferScheduled":
      return {
        severity: "critical",
        summary: `Pengalihan admin ${on} ke ${text(a.newAdmin)} dijadwalkan dan dapat diterima mulai ${new Date(Number(a.acceptSchedule) * 1000).toISOString()}.`,
      };
    case "DefaultAdminTransferCanceled":
      return { severity: "warning", summary: `Pengalihan admin ${on} dibatalkan.` };
    case "DefaultAdminDelayChangeScheduled":
      return {
        severity: "critical",
        summary: `Jeda pengalihan admin ${on} akan diubah menjadi ${text(a.newDelay)} detik.`,
      };
    case "DefaultAdminDelayChangeCanceled":
      return { severity: "warning", summary: `Perubahan jeda admin ${on} dibatalkan.` };
    case "IssuerRegistered":
      return { severity: "info", summary: `Penerbit ${text(a.issuerId)} didaftarkan.` };
    case "IssuerStatusChanged": {
      const status = ISSUER_STATUS[Number(a.status)] ?? text(a.status);
      const severity: Severity =
        status === "Revoked" ? "critical" : status === "Suspended" ? "warning" : "info";
      return { severity, summary: `Status penerbit ${text(a.issuerId)} menjadi ${status}.` };
    }
    case "KeyAdded":
      return {
        severity: "warning",
        summary: `Kunci ${text(a.signer)} ditambahkan untuk penerbit ${text(a.issuerId)} dan aktif mulai ${new Date(Number(a.validFrom) * 1000).toISOString()}.`,
      };
    case "KeyRetired":
      return {
        severity: "warning",
        summary: `Kunci ${text(a.signer)} milik penerbit ${text(a.issuerId)} dipensiunkan mulai ${new Date(Number(a.validUntil) * 1000).toISOString()}.`,
      };
    case "KeyCompromised":
      return {
        severity: "critical",
        summary: `Kunci ${text(a.signer)} milik penerbit ${text(a.issuerId)} ditandai bocor sejak ${new Date(Number(a.compromisedAt) * 1000).toISOString()}.`,
      };
    case "KeyRejected":
      return {
        severity: "critical",
        summary: `Kunci tertunda ${text(a.signer)} untuk penerbit ${text(a.issuerId)} ditolak oleh ${text(a.approver)}. Periksa siapa yang menambahkannya.`,
      };
    case "Paused":
      return {
        severity: "critical",
        summary: `${on} di-pause oleh ${text(a.account)}; jangkar baru berhenti.`,
      };
    case "Unpaused":
      return { severity: "warning", summary: `${on} dijalankan lagi oleh ${text(a.account)}.` };
    case "Anchored": {
      const root = a.superRoot as Hex;
      if (await ctx.knownRoot(root)) {
        return { severity: "info", summary: `Batch ${text(a.batchId)} dijangkarkan.` };
      }
      return {
        severity: "critical",
        summary: `Root ${root} dijangkarkan sebagai batch ${text(a.batchId)} tetapi tidak dibuat layanan ini. Periksa kunci relayer.`,
      };
    }
    case "Revoked": {
      const reason = Number(a.reason);
      if (reason === 4) {
        return {
          severity: "warning",
          summary: `Guardian mencabut leaf ${text(a.leaf)} penerbit ${text(a.issuerId)} karena kunci bocor.`,
        };
      }
      if (!(await ctx.knownRevocationTx(log.txHash))) {
        return {
          severity: "warning",
          summary: `Leaf ${text(a.leaf)} penerbit ${text(a.issuerId)} dicabut oleh ${text(a.revoker)} di luar layanan ini.`,
        };
      }
      return { severity: "info", summary: `Leaf ${text(a.leaf)} dicabut lewat layanan ini.` };
    }
    default:
      return { severity: "warning", summary: `Event ${log.eventName} tidak dikenal di ${on}.` };
  }
}

export function jsonArgs(args: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) out[k] = typeof v === "bigint" ? v.toString() : v;
  return out;
}
