// Groups of posture checks and what a pass does not show for each, as fixed
// text keyed by the check's name.

export const GROUPS: { title: string; names: string[] }[] = [
  { title: "Keys", names: ["key_provider", "key_hardware_bound", "keystore", "pcr_policy"] },
  { title: "Isolation and state", names: ["air_gap", "sandbox_requires_bwrap", "agent_state_encryption"] },
  { title: "Audit", names: ["audit_log"] },
  { title: "Agents", names: ["runaway_trips", "agent_manifests"] },
  { title: "Gateway", names: ["engines_bypass", "engine_uid"] },
  { title: "Console", names: ["console", "console_trust", "console_test_login", "console_admins", "console_changes"] },
];

export function groupOf(name: string): string {
  if (name.startsWith("agent_manifest:")) return "Agents";
  for (const g of GROUPS) if (g.names.includes(name)) return g.title;
  return "Other";
}

export const LIMITS: Record<string, string> = {
  key_provider: "A pass shows the key is held as the provider promises and that it opens. It does not show the key is safe from root on the machine. With the file provider the key is plaintext on disk and a pass says only that file modes keep other users out.",
  key_hardware_bound: "Never passes on this build: a pass needs TPM endorsement-key attestation, which is not built. What the check reads is what the TPM says of itself, so a result is evidence and not proof. It does not show the TPM is not shared with a host or another guest.",
  keystore: "A pass shows the keystore opened for the provider in use and is the one on record. Whether keys are rotated, or when, is not measured.",
  pcr_policy: "A pass shows the sealed files record a PCR selection. It does not unseal the other sealed files, does not show a selection is a good one, and does not look for copies of a key outside the keys directory.",
  air_gap: "A pass shows air-gap mode is on. It does not show the machine has no route out.",
  sandbox_requires_bwrap: "A pass reports the requirement and whether bwrap is on the path of the process that ran the check. It does not run a sandbox.",
  agent_state_encryption: "The check reads file names and first bytes. It does not open the files, so it does not show an encrypted file opens with the key in use.",
  audit_log: "A pass shows the log is intact as far as the audit key shows. It does not show nothing was cut from its end: keep an anchor off the machine and check against it.",
  runaway_trips: "A pass shows the pause records and the audit entries agree. A pause record removed by hand together with its entry is not seen; the log's soundness is the audit check's to show.",
  agent_manifests: "A pass with no agent registered says only that none is registered.",
  engines_bypass: "A pass shows no socket listens on the ports the check knows. An engine on another port, a Unix socket or another interface is not seen. It reads the tables of the process that ran it, and does not show the gateway is running.",
  engine_uid: "A pass shows what is set, not who owns the engine's port at a request.",
  console: "The check reads the tables of the process that ran it and the account database of its machine. It does not look at the console's TLS settings, certificate or libraries.",
  console_trust: "A pass compares dates and checks that each certificate on a path is signed by the next. It does not verify key use, path rules or a CRL's signature, and it counts an enrolled certificate by its pin, not by whether it can sign in.",
  console_test_login: "The check reads the setting in force and the log's entries. A switch-off the kernel has not yet recorded still shows the login as on.",
  console_admins: "The check counts persons by the person the operator file asserts.",
  console_changes: "A pass shows the version files and the audit entries agree. It does not show a change was the one that was signed.",
};

export const AGENT_LIMIT = "A pass shows the manifest checks now. It does not show the agent behaves within it, and it does not read the setting that lets the kernel register an agent with no manifest.";

export function limitFor(name: string): string {
  if (name.startsWith("agent_manifest:")) return AGENT_LIMIT;
  return LIMITS[name] ?? "The kernel does not return a note on what a pass of this check leaves out. The check's reason is the whole of what it measured.";
}
