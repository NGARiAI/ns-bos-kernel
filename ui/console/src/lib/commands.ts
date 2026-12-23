// The shell commands the console shows for a person to run. A command is built
// only from a record whose fields match the kernel's own patterns; any other
// record gets no command, so a kernel string never reaches a shell line.

import type { AgentRequest, PendingChange, Trip } from "./api";
import { AGENT_NAME, isDigest } from "./links";

/** A trip id: 16 lowercase hex digits (the kernel's TRIP_ID). */
export const TRIP_ID = /^[0-9a-f]{16}$/;
/** A request id: r and 15 lowercase hex digits (the kernel's request id). */
export const REQUEST_ID = /^r[0-9a-f]{15}$/;
/** The limits a release may raise (the kernel's CEILINGS). */
export const CEILINGS: readonly string[] = ["task_steps", "task_tool_calls", "task_tokens", "task_seconds"];
/** Each trip reason and the limit the kernel records with it (TRIP_REASONS). */
export const TRIP_REASONS: Readonly<Record<string, string>> = {
  steps: "task_steps",
  tool_calls: "task_tool_calls",
  tokens: "task_tokens",
  seconds: "task_seconds",
  repeat: "repeat_calls",
  no_progress: "idle_calls",
  errors: "tool_errors",
  fault: "-",
};

export const MALFORMED_TRIP = "Malformed record; inspect it with `ns-bos agents trips`";
export const MALFORMED_REQUEST = "Malformed record; inspect it with `ns-bos agents requests`";

export type TripCommands = { release: string; end: string; extends: boolean };

/** The release commands for a trip, or null when the record is not the one the
 *  kernel writes. */
export function tripCommands(trip: Trip): TripCommands | null {
  if (typeof trip.trip !== "string" || !TRIP_ID.test(trip.trip)) return null;
  if (trip.unread && Object.keys(trip.unread).length > 0) return null;
  const reason = trip.reason;
  if (typeof reason !== "string" || !Object.hasOwn(TRIP_REASONS, reason)) return null;
  if (trip.limit !== TRIP_REASONS[reason]) return null;
  const extend = CEILINGS.includes(trip.limit);
  return {
    release: extend ? `ns-bos agents release ${trip.trip} --resume --extend ${trip.limit} N` : `ns-bos agents release ${trip.trip} --resume`,
    end: `ns-bos agents release ${trip.trip} --end`,
    extends: extend,
  };
}

/** The approve and deny commands for a request, or null for a malformed id. */
export function requestCommands(request: AgentRequest): { approve: string; deny: string } | null {
  if (typeof request.id !== "string" || !REQUEST_ID.test(request.id)) return null;
  return { approve: `ns-bos agents approve ${request.id}`, deny: `ns-bos agents deny ${request.id}` };
}

/** What each task limit counts (the kernel's runaway limits), for "25 of 25 model requests". */
export const LIMIT_UNITS: Readonly<Record<string, string>> = {
  task_steps: "model requests",
  task_tool_calls: "tool calls",
  task_tokens: "tokens",
  task_seconds: "seconds",
  repeat_calls: "identical calls",
  idle_calls: "calls with no new result",
  tool_errors: "failed or refused calls",
};

/** A change id: 16 lowercase hex digits (the kernel's change id). */
export const CHANGE_ID = /^[0-9a-f]{16}$/;

export const MALFORMED_CHANGE = "Malformed record; inspect it with `ns-bos changes list`";

/** The suspend and resume commands for an agent, or null for a name the kernel does not use.
 *  The suspend command ends at its reason placeholder; what is copied ends at `--reason `,
 *  so it fails until a reason is typed. */
export function agentCommands(name: string): { suspend: string; suspendCopy: string; resume: string } | null {
  if (typeof name !== "string" || !AGENT_NAME.test(name)) return null;
  return { suspend: `ns-bos agents suspend ${name} --reason TEXT`, suspendCopy: `ns-bos agents suspend ${name} --reason `, resume: `ns-bos agents resume ${name}` };
}

/** The role the kernel requires of the requester's signature for each change class (ROLES_FOR_CLASS). */
export const REQUESTER_ROLES: Readonly<Record<string, string>> = {
  "console.access": "admin",
  "console.session": "admin",
  "console.trust": "admin",
  "console.roles": "admin",
  "console.test_login": "admin",
};

export type ChangeCommands = {
  digest: string;
  /** The requester's signing command, offered while no requester signature is filed. */
  sign: { text: string; role: string | null } | null;
  /** The second signature, offered once a requester's verifies, none fails, and the verified approvals are fewer than the kernel derives. */
  approve: string | null;
  /** Why neither command is offered, when neither is. */
  none: string | null;
};

/** The commands that sign a pending change, with the digest the command line
 *  prints last, or null unless the record has the id and digest the kernel
 *  writes. Each command is offered only where the kernel would take it. */
export function changeCommands(change: PendingChange): ChangeCommands | null {
  if (typeof change.id !== "string" || !CHANGE_ID.test(change.id) || !isDigest(change.change_sha256)) return null;
  if (change.unread && Object.keys(change.unread).some((k) => k !== "signatures")) return null;
  const digest = change.change_sha256;
  const sigs = change.signatures;
  if (!Array.isArray(sigs)) return { digest, sign: null, approve: null, none: "The kernel could not judge the signatures filed, so no command is offered." };
  const requesters = sigs.filter((s) => s.role === "requester");
  const approvers = sigs.filter((s) => s.role === "approver");
  const needed = change.derived?.approvals ?? 0;
  if (requesters.length === 0) {
    const role = typeof change.class === "string" && Object.hasOwn(REQUESTER_ROLES, change.class) ? REQUESTER_ROLES[change.class] : null;
    return { digest, sign: { text: `ns-bos changes sign ${change.id}`, role }, approve: null, none: null };
  }
  if (sigs.some((s) => !s.signature_verifies)) return { digest, sign: null, approve: null, none: "A signature filed on this request does not verify, so the command line refuses to add another." };
  if (needed < 1) return { digest, sign: null, approve: null, none: "The kernel derives that this change needs no second signature." };
  if (approvers.filter((s) => s.signature_verifies).length >= needed) return { digest, sign: null, approve: null, none: "The signatures this change needs are filed." };
  return { digest, sign: null, approve: `ns-bos changes approve ${change.id}`, none: null };
}

/** The command that confirms the change pending confirm, or null for an id the kernel does not write. */
export function confirmCommand(id: unknown): string | null {
  return typeof id === "string" && CHANGE_ID.test(id) ? `ns-bos changes confirm ${id}` : null;
}

/** The change class that each kind of setting belongs to (the kernel's classes). */
export const SETTING_CLASSES = {
  access: "console.access",
  session: "console.session",
  trust: "console.trust",
  roles: "console.roles",
} as const;
export type SettingKind = keyof typeof SETTING_CLASSES;

/** One command of the settings page: what is shown, what is copied (it ends
 *  before the part a person fills in), the word that is drawn as the
 *  placeholder, and who runs it. */
export type SettingsCommand = { text: string; copy: string; placeholder?: string; placeholders?: string[]; role: string; label: string };

/** Examples of a value as JSON, written as the shell must receive it. */
export const SETTING_EXAMPLES: Readonly<Record<SettingKind, readonly string[]>> = {
  access: ["--set /console/enabled=true", `--set /console/bind='{"interface":"lo","address":"127.0.0.1","port":9443}'`],
  session: [`--set /console/banner='"Authorized use only"'`, "--set /console/session/idle_seconds=300"],
  trust: ["--set /console/trust/crl_max_age_hours=72"],
  roles: [`--set /console/roles/USER='["console-viewer"]'`],
};

/** The command that drafts a change of one class, or null for a class the kernel does not take.
 *  What is copied ends at `--by `, so the user id and the change are typed by the person. */
export function settingDraft(kind: SettingKind): SettingsCommand | null {
  const cls = Object.hasOwn(SETTING_CLASSES, kind) ? SETTING_CLASSES[kind] : null;
  if (!cls || !Object.hasOwn(REQUESTER_ROLES, cls)) return null;
  return {
    text: `ns-bos changes draft ${cls} --by USER --set PATH=JSON`,
    copy: `ns-bos changes draft ${cls} --by `,
    placeholders: ["USER", "PATH=JSON"],
    role: "Run as the kernel's user. It needs no card and prints the change id and its digest.",
    label: `Copy the command that drafts a ${cls} change`,
  };
}

/** The commands that sign, apply and confirm a drafted change, offered for the classes the kernel takes. */
export function settingFlow(): SettingsCommand[] {
  return [
    {
      text: "ns-bos changes sign ID",
      copy: "ns-bos changes sign ",
      placeholder: "ID",
      role: "The requester signs with a card that holds the role the class needs (admin for these classes), and must be the person who drafted it. A change that needs a second person is not applied until that person has approved.",
      label: "Copy the command that signs a drafted change",
    },
    {
      text: "ns-bos changes approve ID",
      copy: "ns-bos changes approve ",
      placeholder: "ID",
      role: "Only where the kernel derives that a second person must sign: another person with a card that holds console-approver (admin for a first grant).",
      label: "Copy the command that approves a drafted change",
    },
    {
      text: "ns-bos changes apply ID",
      copy: "ns-bos changes apply ",
      placeholder: "ID",
      role: "Run as the kernel's user, with no card. Run it after every signature the change needs is filed. It asks the kernel to apply the change; the kernel runs every check at its next tick, refuses a change that fails one and records the refusal.",
      label: "Copy the command that asks the kernel to apply a change",
    },
    {
      text: "ns-bos changes confirm ID",
      copy: "ns-bos changes confirm ",
      placeholder: "ID",
      role: "Only for a change with a confirm timer: the requester's or an approver's card signs the confirm code that the Approvals page shows. Without it the kernel reverts the change.",
      label: "Copy the command that confirms a change",
    },
  ];
}

/** The command that imports a revocation list. */
export const CRL_IMPORT: SettingsCommand = {
  text: "ns-bos console crl import FILE",
  copy: "ns-bos console crl import ",
  placeholder: "FILE",
  role: "No card: an import can only add revocations or refresh dates.",
  label: "Copy the command that imports a revocation list",
};
/** The command that switches a test login off, with no card. */
export const TEST_LOGIN_OFF: SettingsCommand = {
  text: "ns-bos console test-login disable",
  copy: "ns-bos console test-login disable",
  role: "No card. It switches the test login in force off.",
  label: "Copy the command that switches the test login off",
};
