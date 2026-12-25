# Audit log

The data plane appends one JSON line per event to
`$NGARI_DATA_DIR/sovereign/audit/sovereign_audit.log` (mode 0600), under an
exclusive lock, with an fsync after each line. Each data plane start writes a
`key_provider` entry (which provider holds the key, whether it is hardware-bound and ok, whether air-gap mode was on, as `air_gap`, and whether FIPS mode was required, as `fips`), and, when the log holds no such entry under the store's audit keys, a keyed `command_entries_keyed` entry (actor `system`, resource `audit`, details
`actions`: the four actions below, which count with no MAC only before it, and
the flag that card proofs are required: after it a pin or card check that
claims possession counts for it only with a card proof that verifies), and `store_encrypted` (with the `size` stored, in bytes), `retrieve_decrypted` and `delete`
write one per call. With `NGARI_OPERATOR_AUTH=card`, the `keys` commands add an
`operator_auth` entry (see `PIV_CAC.md`). When they change something,
`keys migrate`, `keys export-recovery` and `keys restore` record
`key_migrated` (`tcti`, the TPM the key went to), `recovery_exported`
(resource the bundle path; for a store with a keystore, `format`, the bundle
format version, and `keystore`, the SHA-256 of the keystore file it holds)
and `key_restored` (`pcrs`, the PCR selection;
`rebound`, whether an existing seal was rebound; `set_aside`, the name of a
sealed file set aside, or null; for a store with a keystore, `keystore`, its
SHA-256, which is the only detail on the `passphrase` provider), with the operator as the actor when the gate checked one
(the named operator's user id, else the card's fingerprint) and `local`
otherwise. `keys pin-operator` records `operator_pinned` (resource the user
id, details `name` and `fingerprint`, and for a reissued card `replaces` and
`person`; also `possession` (`checked` or `not checked`), `factory_pin`
(`not accepted` or `partly tested`) and, with two admins, `second` (their user
id and fingerprint) and `pinning_sha256`; `PIV_CAC.md`), `keys reactivate` records `operator_reactivated`
(resource the user id, no details) and `keys set-roles` records
`roles_changed` (resource the user id, details `from` and `to`, and for an
`admin` grant by two admins `second` and `grant_sha256`); with roles
set, `operator_auth` also names the `role` checked. A card that `keys card-check
--record` checks writes `operator_card_checked` (resource the user id, details
`fingerprint`, `possession` and `factory_pin`, and the card's signed proof of
the check, which a pin made with the card's check also keeps; `PIV_CAC.md`), and a card refused at
enrolment or recording writes `operator_pin_refused` (resource the user id or
`-`, details `reason` and `fingerprint`; the reasons are `factory pin`,
`default puk`, `default management key`, `possession`, `locked`, `final try`,
`count low`, `second admin`, and "audit key" or "other audit key" when the
audit key could not be used). `operator_pin_refused` is keyless. The four
commands that write `operator_pinned`, `operator_card_checked`,
`roles_changed` and `operator_reactivated` load the audit key before any PIN
is asked, in the way `audit verify` does, and write those entries with a MAC
under it; if the key was replaced while the command waited, it is loaded again
once and the entry written again. They refuse, changing nothing, when the store
has a key that cannot be loaded or that does not check the log's last keyed
entry (set `NGARI_KEY_PROVIDER`, and `NGARI_PASSPHRASE_FILE` for a passphrase
store, as the kernel has them). Only a store with no key file and no keyed
line, such as one whose first operator is pinned before the first start, gets
them with no MAC; an append of one of the four with no key that finds a keyed
line in the last 64 KiB of the log, as when a kernel started after the command
looked, is refused, and the command loads the key and writes it again. No entry holds a key or a PIN. `records sign` records
`esignature` and `esignature_refused` (`ESIGNATURES.md`). `agents sponsor` records
`agent_sponsored` (resource the agent's name, the sponsor's user id as the
actor, details `agent_type`, `not_after`, `manifest_sha256`, `fingerprint`
and `replaced`) and `agent_sponsor_refused` (`reason`: why the card or the
role check refused; `too large` for a manifest that could be over the most
the kernel reads, found before the PIN with the actor `unknown`, or that is
over it once signed, with the card's fingerprint as the actor; or, with the
card's fingerprint, why a signed manifest does not check, `exists` for one
another manifest took the name of while the card signed, and `error` for
one that could not be put in place; a manifest in place whose directory
could not be synced is recorded as `agent_sponsored`; `AGENT_IDENTITY.md`).
`agents release` records `runaway_released` and `runaway_release_refused`,
and `agents end-held` records `held_task_ended` and `held_task_end_refused`
(Runaway release entries, below).
`agents suspend` and `agents resume` record `agent_suspended` and
`agent_resumed` (resource the agent's name, the operator as the actor,
details `fingerprint` and `suspension_sha256`), and `agent_suspend_refused`
and `agent_resume_refused` (`reason`). `agents approve` and `agents deny`
record `agent_request_approved` (details `request`, `list`, `target`,
`hours` and `fingerprint`) and `agent_request_denied` (the same without
`hours`), and `agent_approval_refused` (`reason`).
`state encrypt` and `state decrypt`
record `state_encrypted` and `state_decrypted` per file (`bytes`) and once
for `comm` (`messages`), with the same actors; `state decrypt` is gated like
the key commands. These carry a MAC from the key the
command used. No key material, passphrase or PIN is recorded.

## Keystore entries

A keystore is recorded before it is put in place, by `keys migrate
--keystore` and by `keys restore` when it writes the bundle's copy: a
`keystore_change` entry with resource `keystore.json` and details `sha256`
(of the file), `previous` (the SHA-256 of the file it replaces, or null for
a first one), `serial` (the keystore's count of its changes) and `reason`
(`migrated`, `restored`, or `created` for the keystore a new `tpm2` or
`passphrase` store gets at its first start, with the actor `system`). `keys rotate` records a `keystore_change` with
the reason `rotated`, `previous` set, and `purpose` and `key`, the purpose
and the id of the new key; once the file is in place it records a second
one with the reason `completed` and `previous` null. A rotation the kernel makes
itself is recorded the same way, with the actor `system` and `automatic`
true, and one it could not make as `key_rotation_failed`, with the purpose
as its resource and the kind of error as `reason`. `keys rotate --kek`
records the pair with the reason `key-encryption key changed`, after a
`recovery_exported` for the bundle it writes first. `keys retire` and
`keys destroy` record the same pair, with the reasons `retired` and
`destroyed` and with `key` and `state`, the id of the key and what became
of it. When a command was cut
short before that second record, the next start writes it, with the actor
`system` and the reason `completed`, or `not completed` when the file
before the change is the one in place. `keys accept-keystore` records
`keystore_accepted` with `sha256` and `serial`, and, for a keystore that
lacks an audit key entries of the log are under, `audit_keys_lost`, their
ids. `keys rewrite` records
`records_rewritten` when it rewrote anything, with the id of the active
records key as its resource and the counts `rewritten`, `already` (under
that key before the run) and `unreadable` (opened by no key and left as
they were). `state rewrite` records `state_rewritten` the same way for
agent state, with the id of the state key in use as its resource. All of
these carry a MAC
under the keystore's audit key. A start compares the keystore file with
the last of them and stops when they differ (`KEY_PROVIDERS.md`).

## Model entries

These entries are written when the manager comes from
`NSBOSKernel.inference_manager()`, which gives it the kernel's own audit
method, or when an application builds `InferenceEngineManager(audit=...)`
with a hook that calls `record`. A manager built with no hook logs a refusal
as a warning and writes no audit entry.

Each model refused at selection gives one `model_refused`
entry, actor `kernel`: the resource is the model name, or `-` for a name a
manifest could not list, and the details are `reason`, a fixed word, and `engine`. A pinned signing
key that goes missing while the manager runs gives one `model_key_missing`
entry: the resource is `signer.pem` and the detail is `reason`,
`key missing`. Nothing else goes in: no key, signature, digest or file path
(`MODEL_SIGNING.md`).

## Tool call entries

These entries are written only through the audit hook of an
`InferenceEngineManager`, as the model entries are: a manager from
`NSBOSKernel.inference_manager()`, or one an application builds with
`audit=...`. `OllamaInterface.chat_with_tools` called with no hook, or a
manager with none, logs a refusal as a warning and writes no audit entry.
`OllamaInterface.chat_with_tools` called directly records no trip.

| Entry | Resource | Details |
|-------|----------|---------|
| `output_check_refused` | the tool name, or `-` | `reason`, `attempt` |
| `runaway_tripped` | the task id, or `-` | `reason`, `limit`, `count`, `value`, `trip`, `agent` |

Each tool call that the tool loop refuses, and so does not run, gives one
`output_check_refused` entry, actor `kernel`. The resource is the tool's
name when the caller declared it and a model manifest could list it, and
`-` otherwise: a model chooses the name in a call. `reason` is one fixed
word: `type`, `enum`, `required`, `additionalProperties`, `minimum`,
`maximum`, `minLength`, `maxLength`, `minItems`, `maxItems`, `finite`,
`depth`, `size`, `schema`, `undeclared` or `duplicate_key`
(`AGENT_RUNTIME.md`, "Checked arguments"). `attempt` is the number of the
refused round in a row, 1 to 3. A stop for `budget` writes no entry of its
own: each refusal that led to it is recorded. Nothing else goes in: no argument,
value, key, schema path or text from the reply.

A tool loop given a runaway guard that trips gives one `runaway_tripped`
entry, actor `kernel` (`RUNAWAY.md`). The resource is the id of the task
the loop ran in, when the scheduler ran it, `(not a name)` for a task id
that is not one `create_task` makes, and `-` outside a task. `reason` is one fixed
word: `repeat`, `no_progress`, `errors`, `steps`, `tool_calls`, `tokens`,
`seconds` or `fault`, a guard that failed. `limit` is the name of the task
limit it reached: `repeat_calls`, `idle_calls`, `tool_errors`, `task_steps`,
`task_tool_calls`, `task_tokens` or `task_seconds`, and `-` for `fault`.
`count` is how far the counter got and `value` is the limit, both whole
numbers, 0 for `fault`. There is one entry for each trip: a call made again
with a guard whose trip is recorded writes none. No tool name, argument,
result or text from the reply goes in.

## Runaway release entries

| Entry | Resource | Details |
|-------|----------|---------|
| `runaway_released` | the task id, or `(not a name)` | `trip`, `outcome`, `operator`, `agent`, `fingerprint`, `extend`, `extend_by` |
| `runaway_release_refused` | the agent's name, or `-` | `reason`, `trip` |
| `held_task_ended` | the task id | `reason`, `agent`, `operator`, `fingerprint` |
| `held_task_end_refused` | the task id | `reason`, `task` |

A trip in a task of a registered agent pauses the agent: the kernel files
its pause record first, then writes `runaway_tripped` with two more
details, `trip`, the trip's random id of 16 hex digits, and `agent`, the
agent's name (`RUNAWAY.md`, The pause). A trip while an open trip pauses
the agent writes no entry. A trip in a task of no registered agent has
neither detail.

`agents release` writes `runaway_released` with no MAC, as the other
`agents` commands do: the operator's user id is the actor, `outcome` is
`resumed` or `ended`, `operator` repeats the user id, `fingerprint` is the
card's, and `extend` (the ceiling raised) and `extend_by` (by how much)
are there only for a resume that raised one. `runaway_release_refused`
records each refusal under `unknown` with the agent's name, or `-` for a
trip that is not open, and the trip id. `reason` is one of `not open`,
`released` (the trip was released once already), `damaged` (a pause record
that does not read), `third trip`, `no extend`, `not a ceiling`, `wrong
limit`, `too large`, `extended`, `no terminal` and `name`, all found before
the PIN, or, from the card check under the card's fingerprint, `rate` (the
operator's sixth release in an hour, before the PIN is used), `role`,
`final try`, `locked` (the card's tries, read before the PIN) and the other
card reasons of `agents resume`. No PIN, path or text goes in.

`agents end-held` ends a task held with no trip id (`RUNAWAY.md`, Ending a
hold with no trip). It writes `held_task_ended` with no MAC: the operator's
user id is the actor, `reason` is the hold's own (`counters`, `status`,
`delegation`, or a trip reason; `(not a reason)` for any other text in
`tasks.json`, which the end record keeps and no entry does), `agent` is the task's agent id or `(not a
name)`, and `fingerprint` is the card's. `held_task_end_refused` records
each refusal under `unknown` with the task id and the task id again as
`task`. `reason` is one of `unreadable` (tasks.json is encrypted, too large
or does not read, or the task is held with a `held` that is no object), `unknown` (no such task), `not held`, `trip` (a trip
holds it: `agents release`), `filed` (an end is filed already), `filed,
does not match` (a file at the end record that does not read or does not name
the hold), `no terminal` and `typed`, all found before the PIN, or, from the card check
under the card's fingerprint, `final try`, `locked` and the other card
reasons of `agents resume`. No PIN, path or text goes in.

## Gateway key entries

These entries are written by the `gateway keys` commands and by
`GatewayKeys.check_key` (`AGENT_IDENTITY.md`, Gateway keys), and by the launcher
of the gateway for each run of agent code (`GATEWAY.md`, Runs of agent code). A
kernel that only runs writes none of them.

| Action | Actor | Resource | Details |
|--------|-------|----------|---------|
| `gateway_key_minted` | The operator's user id; `agent:<name>` for a successor | The agent | `key` (the key's id), `manifest`, `uids`, `not_after`, `renew_until`, `record_sha256`; `operator`, `fingerprint`, `signed_at`, `nonce`, `signature` (the card's signature, hex, over the key's id and the SHA-256 of its secret with the rest) and `body_sha256` (the SHA-256 of the bytes the card signed) for a key minted with a card; `renews` (the id of the key it succeeds) for a successor; `run` (true) for the key of a sandboxed run, which the kernel mints with no card and so writes with the actor `kernel` and no operator |
| `gateway_key_renewed` | `agent:<name>` | The agent | `key`, `successor` |
| `gateway_key_revoked` | `operator` for the command, `kernel` for a reuse, the end of a run or a state only `keys.json` held | The agent, or `-` for an id in no record | `key`, `reason`: `operator`, `reuse`, `file` or `run` (the run the key was minted for is over) |
| `gateway_key_mint_refused` | The card's fingerprint, or `unknown` | The agent | `reason` |
| `gateway_refused` | `kernel` | The key's id, or `-` when no secret matched | `reason`, `uid`, `count` |

`gateway_key_minted`, `gateway_key_renewed` and `gateway_refused` carry a
MAC from the audit key, and so does a `gateway_key_revoked` for a reuse, the end
of a run or for a state only `keys.json` held.
`gateway_key_revoked` from `gateway keys revoke` and
`gateway_key_mint_refused` carry none: the first is written with no key at
hand, the second while the command has changed nothing. A key record counts
only with a `gateway_key_minted` entry whose MAC checks, and a key is
retired only by such an entry that names it in `renews`; a revocation
counts with or without a MAC, since it only takes access away. A key is let through only while the whole log's chain
holds and every chained entry is written as the data plane writes it.
Entries are taken by the action they parse to, however it is spelled. No entry
holds a key, a secret or the SHA-256 the store keeps of one.

## Intake entries

These entries are written by `intake check` (`CONTENT_INTAKE.md`) when the
kernel's data directory exists. The actor is `local` and the resource the
SHA-256 of the file, or `-` for a file that was not read. Details are fixed
words, counts and SHA-256s; no entry holds the file's name or any of its
text.

| Action | Details |
|--------|---------|
| `intake_received` | `sha256`, `format`, `bytes`, `origin` (`check`) |
| `intake_finding` | `sha256`, `rule`, `count`, `mode` (`block` or `monitor`), `outcome` (`held`, `flagged` or `refused`); one per rule that found something |
| `intake_held` | `sha256`, `clean_sha256`, `reason` (`finding`) |
| `intake_refused` | `sha256` (`-` for a file not read), `reason`: a refusal word of `CONTENT_INTAKE.md`, or `error` when the check itself failed |
| `intake_rebuilt` | `sha256`, `clean_sha256`, `chars` (of the clean copy), `ms` |

A file that is read gives `intake_received` before it goes to the sandbox,
then its findings, then one entry that ends the check: `intake_held`,
`intake_refused`, or `intake_rebuilt` for a clean copy that is delivered.
Each is written before the next, so a log that ends after
`intake_received` or a finding shows a check that did not finish, never a
delivery. When `intake_received` cannot be written the file is not sent to
the sandbox. The command writes them with no key at hand, so they carry no
MAC, like `agent_sponsor_refused`; their hash and chain are checked. An
entry that cannot be written makes the command exit 2.

## API service entries

These entries are written only while the API service is on
(`NGARI_API_SERVICE=1`, `API_SERVICE.md`), through the kernel's own audit
method, actor `kernel`. The uid and pid are the peer's, as the operating
system gives them for the connection.

| Entry | Resource | Details |
|-------|----------|---------|
| `api_call` | The method | `uid`, `pid`, `outcome` |
| `api_refused` | The method, or `-` | `uid`, `pid`, `reason` |

`api_call` is written twice for each call. The first, with the outcome
`started`, is written before the method runs, and a call whose first entry
is not written is not made. The second is written once the method has
returned or raised, after the entries the call itself causes. Its `outcome`
is `ok`; `refused`, when the kernel refuses the call; `failed`, for any
other error; or `result withheld`, when the call was made and its result
cannot be sent. A `started` entry with no second entry after it is a call
whose outcome entry is not written, or one cut short by the end of the
process. A call still running when the kernel's stop has waited for it up
to 60 seconds (`API_SERVICE.md`, Stopping) goes on, and its outcome entry
and the entries it writes can come after `kernel_stopped`.

`api_refused` is written for a connection that reaches no method. Its
`reason` is `no credentials` or `uid not allowed` (the `uid` and `pid` are
null when there are no credentials), `group not held`, `unknown method`,
`too large`, `incomplete` or `malformed`. The resource names the method
only when it is one the service offers: a name the service does not know
is written as `-`.

No argument, result, error text or policy content goes into either entry.

## Gateway service entries

These entries are written only while the gateway service runs
(`GATEWAY.md`), through the kernel's own audit method. The gateway keys and
their commands write the entries in Gateway key entries above.

| Action | Actor | Resource | Details |
|--------|-------|----------|---------|
| `gateway_started` | `kernel` | `gateway` | `socket` (always `unix`), `access`: `owner` or `group` |
| `gateway_stopped` | `kernel` | `gateway` | `socket` |
| `gateway_models_listed` | `agent:<name>` | The agent | `key` (the key's id), `uid`, `pid`, `count` (the models listed), `sponsor`, `manifest` |
| `gateway_refused` | `kernel` | The key's id, or `-` when no secret matched or no key was read | `reason`, `uid`, `count`, `first`, `last` (the times of the first and the last refusal, UTC) |
| `gateway_audit_failed` | `kernel` | `gateway` | `first`, `last` (the times of the first and the last entry that failed, UTC, probes left out), `entries` (entries that failed while the gateway was stopped), `calls` (how many were `gateway_call`), `ids` (the request ids of those calls, oldest first, at most 32), `refused_ids` (the request ids of `gateway_request` entries that failed, oldest first, at most 32; such a request never reached the engine), `probes` (probes that failed before this entry) |

`gateway_started` is written before the socket is served, and a start that
cannot be recorded serves nothing. `gateway_stopped` is written last, after
the refusals not yet written, and no gateway entry follows it. `gateway_audit_failed` is written when the
audit log takes an entry again after one the gateway could not write, or at the stop
if it has not been written by then, and the folded `gateway_refused` entries
counted while the gateway was stopped follow it. `gateway_models_listed` is written before the
reply, and a listing that cannot be recorded is not given. Each of these
carries a MAC from the audit key.

`gateway_refused` is written once for each uid, reason and key in each
60-second window, with the number of refusals in `count`, when the window
closes and when the service stops. The window opens at the first refusal.
A thousand requests with bad keys from one uid are one entry with `count`
1000. The entry is written when the window closes, so it can follow the
entry of a grant that came later: `first` and `last` hold the times of the
refusals themselves. The `uid` is null for a peer with no credentials and for
refusals that name no key counted after a window already holds 256 different
ones; a refusal that names a key is never counted under another. The reasons are
the words of the table in `GATEWAY.md`, Refusal reasons. A refusal that
cannot be written is held and written at the next window.

No entry holds a key, a secret, a prompt, a reply, a model name, a header, a
path or the text of an error.

## Gateway proxy entries

These entries are written only while the gateway's proxy serves requests
(`GATEWAY.md`, The proxy), through the kernel's own audit method, as the agent.
Each carries a MAC from the audit key and the `sponsor` and `manifest` of the
agent it is written for.

| Action | Actor | Resource | Details |
|--------|-------|----------|---------|
| `gateway_request` | `agent:<name>` | The agent | `id` (16 hex digits, the first a letter, one for the request), `key` (the key's id), `uid`, `pid`, `model`, `engine` (`ollama`, `llama_cpp` or `vllm`), `stream`, `max_tokens` (the most the engine was asked for), `bytes_in` (the request's body), `reserved` (the tokens held against the agent's day: `max_tokens`, a token for each byte of the body sent, 512 and 32 for each message), `epoch`, `seq` and `state` (the meter's file after the reservation: its epoch, sequence number and the SHA-256 of its counts), `at` (the meter's time when the file was written, in seconds: the clock a start took, moved on by the monotonic clock, or the later time the log showed it; the audit log's own stamp, the wall clock's, is not it) and `day` (the meter's UTC day the request is counted on) |
| `gateway_call` | `agent:<name>` | The agent | `id`, `outcome`, `reason`, `stream`, `prompt_tokens` and `output_tokens` (the engine's report, or null), `bytes_out` (what was sent to the peer), `tools_removed` (the number of calls removed), `ms` (milliseconds from the start of the request), `reserved`, `charged` (the tokens the request counted for once it ended), `epoch`, `seq`, `state`, `at` and `day` (the meter's file after the settling, and the day of the request) |
| `gateway_meter_rebuilt` | `kernel` | `gateway` | `reason` (`file missing`, `older`, `foreign`, `edited`, `ahead` or `not in the log`), `epoch`, `seq`, `state`, `at`, `day` |
| `gateway_tool_removed` | `agent:<name>` | The agent | `id`, `tool` (the tool's name when it is 1 to 128 letters, digits or `.`, `_`, `:`, `/`, `@`, `+`, `-`, else `-`), `reason` (`not declared`, `not listed`, `arguments` or `too many`), `check` (the reason word of the arguments check for `arguments`, else `-`) |

`gateway_request` is written after every check of the request and before the
engine receives it, so before the first byte of a reply is relayed, and a
request that cannot be recorded is not sent. `gateway_call` is written when the
request ends: before a whole reply is given, and before the last piece of a
stream; a whole reply whose entry cannot be written is not given. The
`outcome` is `ok`, `engine failed`, `timeout`, `client gone` or `refused` (the
key or the manifest did not check any more). The `reason` is `-`, or for
`engine failed` one of `unreachable`, `closed`, `status`, `content type`,
`oversized`, `malformed`, `owner` (the socket at the engine's end of the
connection is not owned by an allowed user, or the table could not be read, and
nothing was sent on it), `not accepted` (no process had accepted the
connection within half a second, and nothing was sent on it) and
`error` (the proxy failed in a way it did not foresee). The `gateway_tool_removed` entries of a request are
written before its `gateway_call`. A request that is refused before the engine
is counted in the folded `gateway_refused` entries (Gateway service entries).

`reserved` is the output tokens the request may ask for, a token for each byte
sent and an allowance for the request and for each message, and `charged` is the
engine's counts for a request that finished, at least an eighth of the bytes
sent and received and at most `reserved`, and the whole `reserved` for every
other request (`GATEWAY.md`, Budgets and rate limits). `epoch`, `seq`
and `state` tie each entry to the meter's file: the file is written first, so
a file that is behind the highest `seq` of its epoch in the log, or has
another epoch, or at that `seq` does not hash to the `state`, is not the
log's file, and the next start of the gateway counts the day again from the
entries; a file a few changes ahead is kept at the greater of its counts and
the entries'; a file when the log holds no meter entry at all is kept at its
counts (`not in the log`). `gateway_meter_rebuilt` is written then, as the kernel, when the
proxy is built; it carries the numbers of the file written in its place.

No entry holds a prompt, a reply, the arguments of a tool call, a header, a key
or text an engine or an exception gave. The token counts of `gateway_call` are
what the engine reports: an engine that under-reports gives a count that is too
low, which `charged` corrects up to the floor of the bytes and no further.

## Export entries

These entries are written only when the audit export is used
(`SIEM_EXPORT.md`). The resource is `audit`. Details are fixed words,
counts, SHA-256s and times; none holds a path, an address or anything
from another entry.

| Action | Actor | Details |
|--------|-------|---------|
| `audit_targets_changed` | The operator the gate let through, or `operator` with the gate off | `sha256` (of the new target file), `previous` (of the file it replaces, or null), `kind` (`unix` or `tcp`), `local` (true) |
| `audit_checkpoints_set_aside` | The operator the gate let through, or `operator` with the gate off | `count` and `files` (each file moved aside, with `name`, `sha256`, `entries` and `why`) |
| `audit_export_started` | `exporter` | `kind`, `local`, `from` (the number of the last entry sent before this run, 0 for none) |
| `audit_export_failed` | `exporter` | `reason`: `no target`, `target unreadable`, `target not local`, `udp refused`, `socket not trusted`, `not accepted`, `target not recorded`, `cursor unreadable`, `log does not hold cursor`, `connect failed`, `send failed`, `chain broken`, `entry not mappable`, `entry too large`, `cursor not written` or `error`; `suppressed` (failures not written since the last one that was) |
| `audit_export_resumed` | `exporter` | `attempts` (connects and sends that failed), `since` (when the first failed) |
| `audit_export_stopped` | `exporter` | `sent` (entries this run sent), `bytes` (their messages' size) |

`audit_targets_changed` is written by `audit export target set` with the
key, before the target file is replaced. The other four are written by
`audit export run`, which holds no key, so they carry no MAC, like
`agent_sponsored`: their hash and chain are checked, and until a keyed
entry follows them they can be rewritten without the key (What it cannot
see). In 300 seconds at most one `audit_export_failed` for a failure the
export retries is written, across runs and reasons; while such a failure
lasts it is written again between 300 and about 600 seconds after the
last one, as retries are at most 300 seconds apart (on a clock the wall
clock does not move; across restarts the record's wall clock age counts,
at most 300 seconds); at most one for a
final stop, which a retry failure
never holds back; and one `audit_export_resumed` per written retry
failure. When the record of these windows cannot be used, each run starts
afresh. Failures not written are counted in the next one's `suppressed`
(`SIEM_EXPORT.md`, Delivery). `audit_export_started` and
`audit_export_stopped` are written only by a run that connects. Nothing
is recorded per entry sent.

## Kernel entries

The kernel records its own state changes. The actor is `kernel` when the
caller names no agent: the kernel acting on a request from a caller it does
not authenticate, so the entry shows what was done and not who asked. When
the caller names the agent that acts, and for the state changes of an
agent's task, the actor is `agent:<name>` and the details add who answers
for it (below). Each entry is written after the state it describes is on
disk. Nothing is written when nothing changed (an
unchanged re-registration, a state set to the one it has).

| Entry | Resource | Details |
|-------|----------|---------|
| `kernel_started` | the kernel version | `platform`, `agents`, `agents_sponsored`, `unsponsored_agents_allowed`, `agent_enforcement` |
| `kernel_stopped` | the kernel version | `uptime_seconds` |
| `tick_skipped` | `tick` | `count`, `seconds` |
| `node_id_created` | the node id | none |
| `agent_registered` | the agent id | `name`, `type`, `outcome`, `sponsor`, `manifest`, `unsponsored` (see below) |
| `agent_state_changed` | the agent id | `from`, `to` |
| `task_created` | the task id | `agent_id`, `action`, `priority`, `delegated_by`, `sponsor`, `manifest`, `unsponsored` |
| `task_state_changed` | the task id | `from`, `to`, `sponsor`, `manifest`, `unsponsored` |
| `event_published` | the topic | `file`, `bytes`, `subscribers`, `sponsor`, `manifest`, `unsponsored` |
| `agent_denied` | the manifest list (`tasks_for`, `publish`, `subscribe`, `data`, `tools`), `run`, `register`, `act` or `task` | `target`, `reason`, `request`, `count`, `sponsor`, `manifest`, `unsponsored` |
| `agent_would_deny` | `register`, `act`, `run` or the manifest list | `target`, `reason`, `sponsor`, `manifest`, `unsponsored` |
| `agent_grant_used` | the manifest list | `target`, `request`, `approved_by`, `sponsor`, `manifest`, `unsponsored` |
| `tool_permitted` | the tool's name | `sponsor`, `manifest`, `unsponsored` |
| `twin_updated` | the twin key | none |
| `state_encrypted` | `registry.json` or `tasks.json` | `bytes` |
| `retention_expired` | `comm` | `removed`, `retention_days`, `oldest`, `newest` |

`tick_skipped` is written by the first tick that runs after ticks that did
nothing because the call lock was not free within 30 seconds
(`API_SERVICE.md`), and by the stop, ahead of `kernel_stopped`, for ticks
skipped since the last one. `count` is how many were skipped and `seconds`
the whole seconds since the last tick that ran, or since the kernel was
built when none has run. A retention sweep, a checkpoint and a key
rotation that were due run in the tick that writes it. A count pending
when the process ends without a stop is lost.

In `agent_registered`, `outcome` is `created` or `updated`, `sponsor` is the
user id of the operator who sponsors the agent and `manifest` the SHA-256 of
its manifest (`AGENT_IDENTITY.md`). With `NGARI_ALLOW_UNSPONSORED_AGENTS=1`
an agent whose manifest does not check is still registered: `sponsor` and
`manifest` are then null and `unsponsored` holds the reason, such as
`missing` or `expired`. `kernel_started` records whether that setting was on
as `unsponsored_agents_allowed`. `agents` is how many agents are registered and
`agents_sponsored` how many of them have a manifest that checks at the start;
under enforcement only those may act, and the start banner shows both.

`task_created`, `task_state_changed`, `event_published`, `agent_denied`,
`agent_would_deny`, `agent_grant_used` and `tool_permitted` carry `sponsor` and `manifest` only when their actor is an
agent, with the same meaning, and
`unsponsored` when that agent's manifest did not check at that moment.
`audit show --actor agent:<name>` lists what one agent did.

`agent_denied` records a call the kernel refused: `target` is the topic,
agent name, data key or tool asked for and `reason` is `not listed`,
`unknown agent`, `not sponsored`, `suspended`, `paused` (an agent a runaway
trip paused; `RUNAWAY.md`), for a refused registration
the manifest problem (`missing`, `malformed`, `wrong agent`, `wrong type`,
`not pinned`, `not the sponsor`, `weak key`, `unsupported key`, `signature`,
`expired`, `not yet valid`, `no sponsor role`, `superseded`, `suspended`,
`paused` or `check failed`, and no other), one of
the delegation reasons (`not held
by delegator`, `delegator not sponsored`, `delegator suspended`, `delegator
paused`, `delegator unknown`), `check failed` when the manifest check could not run (resource
`register`, `act`, `run`, or the list; `AGENT_IDENTITY.md`, When the check
cannot run) or, for a call that named no agent, `no agent named` (`AGENT_IDENTITY.md`, Permissions); `request` is the id of the request filed for it, when one
was. A refused registration is recorded under `kernel` with resource
`register`; a refusal of an agent that may not act, and in monitor mode the
`agent_would_deny` that lets it through, under `agent:<name>` with resource
`act`; an unknown id under `kernel` with resource `act` and reason
`unknown agent`. Their `target` is the name or id as given when it could
name an agent, and `(not a name)` otherwise. A task `create_task` refuses
is recorded with resource `task`, under the agent the call named and
`target` its name, or under `kernel` with `target` `-` when it named none:
`reason` is `delegation too deep` for a task that would be delegated by
more than 4 agents, and `tasks per day` for one past the creating agent's
`tasks_per_day` in this UTC day (`RUNAWAY.md`, Tasks the scheduler runs).
A task whose agent's task limits cannot be had is refused as a run, with
resource `run` and reason `suspended` or `check failed`; a task of a paused
agent is refused as a run with reason `paused` and stays pending, and a
model request made in a task of a paused agent is refused with resource
`act` and reason `paused`, both under the agent and folded as below; when they are the
limits of the agent that creates a task, the refusal has resource `task`.
A second run of a task while one is executing is refused with resource
`run`, under the task's agent with `target` its name, or under `kernel`
with `target` `-`, and reason `already running`; it uses that agent's own
budget of refusals a minute whoever made the second call. These refusals, and calls that
name no agent, are recorded one by one the first time each is made. Each
minute, for each resource, at most 100 are recorded one by one for names and
ids no registered agent has, and at most 10 for each registered agent: a
flood of unregistered names or unknown ids cannot use up the budget of
registered agents, and calls that name a registered agent, whoever makes
them, can use up only that agent's own. A repeat of the refusal recorded last for that resource and target,
within an hour, and those over the budget are counted instead; an entry
with `reason` `counted` and `count`, under `kernel`, gives the count at most
once a minute, at each tick and at the stop, and a count whose entry cannot
be written is kept for the next. Every such call is refused whatever is
recorded (`AGENT_IDENTITY.md`, When the check cannot run).
`agent_grant_used` records a call let through once on an operator's
approval: `request` is the grant's id and `approved_by` the operator.
`task_created` carries `delegated_by`, the ids of the agents the task is
delegated by, when it has any (`AGENT_IDENTITY.md`, Delegation).
`agent_would_deny` records a call that was let through only because
`NGARI_AGENT_ENFORCEMENT=monitor` is set, with the same `target` and `reason`
as `agent_denied` would have had (`AGENT_IDENTITY.md`, Monitor mode);
`kernel_started` records `agent_enforcement` as `enforce` or `monitor`.
`tool_permitted` records a tool an agent was let through to call. `store_encrypted`,
`retrieve_decrypted` and `delete` have the actor `system`, or `agent:<name>`
with `sponsor`, `manifest` and `unsponsored` as above when an agent stored,
read or deleted the value.

Payloads, results, error text, message bodies, agent descriptions, memory,
environments and twin values are never in an entry: ids, names, topics, sizes
and state names only. Subscribing is not recorded, as it changes no state. The
log is keyed, not encrypted: these details stay readable with
`NGARI_ENCRYPT_STATE` on. `state_encrypted` is
written once per file, when a plaintext registry or task file is encrypted in
place because `NGARI_ENCRYPT_STATE` is on (`docs/AGENT_STATE.md`).

A failing append (a full disk) raises to the caller of the operation, after its
state is saved, except in `stop()`, which logs it at ERROR and finishes
shutting down. `get_status()` reports `kernel.audited_actions`, counts of what
this process wrote since it started, and the compliance report's `audit_tail`
is the hash of the last entry, the value `audit anchor` prints, so a status
snapshot can be checked against an anchor kept off the machine. Every
published event costs one synced append, about 4 ms on the development
machine and more on an SD card.

## Console entries

The device's identity and the console's settings leave these entries
(`CHANGE_REQUESTS.md`). The kernel writes the ones marked kernel with a MAC.
The command line writes the ones marked keyless without a key, as `agents
suspend` does, and each of them is on the list of actions that need no key,
so `audit verify` passes after them. An action is written by one side only.
No entry holds a PIN, a signature, a certificate, a confirm code or anything
derived from a confirm code.

| Entry | Written by | Resource | Details |
|-------|------------|----------|---------|
| `node_id_created` | kernel, at the first start | the node id | none |
| `change_filed` | keyless | the change id | `class`, `change_sha256`, `base_version`, `derived` (`dangerous`, `approvals`, `reduces_exposure`), `confirm_seconds`, `tests` (`pass`, `fail`, `warn`), `via`, `fingerprint` |
| `change_signed` | keyless | the change id | `role`, `change_sha256`, `user`, `person`, `fingerprint`, `apply_after`, `apply_before` |
| `change_sign_refused` | keyless | the change id | `reason`, `fingerprint` |
| `change_applied` | kernel | the change id | `class`, `change_sha256`, `from_version`, `to_version`, `version_sha256`, `signers` (`user`, `fingerprint`, `role`), `derived`, `confirm_until`, `via` |
| `change_apply_refused` | kernel | the change id | `reason`, `via` |
| `change_confirm_signed` | keyless | the change id | `user`, `fingerprint`, `nonce` |
| `change_confirm_code_issued` | kernel, at a start inside a confirm window | the change id | `confirm_until` |
| `change_confirmed` | kernel | the change id | `user`, `fingerprint`, `nonce`, `to_version` |
| `change_confirm_refused` | kernel, one per change per minute | the change id | `reason`, `user`, `count` |
| `change_reverted` | kernel | the change id | `reason`, `from_version`, `to_version`, `by`, `late` |
| `change_revert_refused` | kernel | the change id, or `-` | `reason` |
| `change_superseded` | kernel | the change id | `by` |
| `change_cancelled` | kernel | the change id | `by`, `created_at` |
| `change_expired` | kernel | the change id | `by`, `created_at` |
| `change_withdraw_signed` | keyless | the change id | `user`, `fingerprint`, `reduces_exposure` |
| `change_withdrawn` | kernel | the change id | `by`, `verified` |
| `change_abort_requested` | keyless | the change id | `user`, `fingerprint` |
| `console_emergency_disabled` | keyless | `console` | `from_version`, `to_version`, `version_sha256`, `fingerprint` |
| `console_crl_imported` | keyless | the SHA-256 of the issuing CA | number, this_update, next_update, sha256, revoked, and reset_change when a crl_reset was used (`CONSOLE_TRUST.md`) |
| `console_crl_refused` | keyless | the SHA-256 of the issuing CA, or `-` | `reason`: not a CRL, delta, scoped, weak digest, no number, no next update, signature, expired, not yet valid, older or not recorded |
| `console_clock_acknowledged` | keyless | clock | old_floor, now, fingerprint, user, node, signed_at, nonce, signature |
| `console_first_grant_acknowledged` | kernel, with the grant's `change_applied` | the change id | `first`, `second` (each `user` and `fingerprint`), `witnessed_by` |
| `console_held` | kernel | `console` | `change` |
| `console_current_set_aside` | kernel, at a start | `console` | `named`, `in_force` |
| `console_started` | kernel, at the console process's hello | `console` | `console_pid`, `console_uid`, `version`, `bind`, `tls_library`, `providers`, `config_version` |
| `console_stopped` | kernel | `console` | `console_pid`, `reason` (`replaced` at a new hello, `exit` when the kernel ends the socket) |
| `console_refused` | kernel, one per uid and reason per minute, and when the socket cannot be built | `console` | `reason`, `source` (`uid N`), `count`, `first`, `last` |
| `console_session_opened` | kernel | the user | `session`, `fingerprint`, `person`, `roles`, `source`, `factor`, `tls_version`, `banner_sha256`, `console_uid`, `console_pid`, `via`, and `supersedes` (the tag of the session it takes the place of) when it replaces one |
| `console_session_refused` | kernel, one per reason, source, fingerprint and factor per minute | the user, or `-` | `reason`, `fingerprint`, `source`, `count`, `first`, `last`, `factor`, `via` |
| `console_session_closed` | kernel | the user | `session`, `reason`, `calls`, `source`, `fingerprint`, `factor`, `via`, and `superseded_by` (the new session's tag) when the reason is `superseded` |
| `console_reads` | kernel, one per session per minute | the user | `session`, `counts` (calls by method), `first`, `last`, `factor`, `via` |
| `console_export` | kernel | the user | `session`, `what`, `sha256` of what was returned, `via` |
| `console_audit_verified` | kernel | `audit` | `job`, `result`, `first_hash`, `last_hash`, `entries`, `ms` |
| `console_test_login_enabled` | kernel, with the change's `change_applied` | the user the login admits | `change`, `expires_at`, `hours`, `reason` |
| `console_test_login_disabled` | kernel, once for each login | the user | `change`, `reason` (`expired`, `operator`, `locked`, `version` or `console off`) |
| `console_test_login` | kernel, one for an attempt that reached the PIN | the user | `ok`, `reason`, `source`, `failures`, `locked`, `change`, `factor`, `via` |
| `console_test_login_active` | kernel, at a start while the login is on | the user | `change`, `expires_at` |

The console API's entries (`CONSOLE_API.md`) are written by the kernel and are
keyed. The actor of the session entries is the operator's user id and
`session` is the first 16 hex digits of the session id: the whole id, a
cookie, a certificate's bytes, a PIN and a confirm code are never in an entry.
`factor` is `card` or `pin only` (a test login session, whose `via` is
`console-test`). `console_session_closed` has `reason` `logout`,
`certificate changed`, `console exit`, `superseded` (a login that passed its
checks took the session's place), `idle`, `lifetime`, `role`,
`test login off`, `kernel stop` or the reason of the
check that ended the session (`revoked`, `chain`, `certificate dates` and the
others in `CONSOLE_API.md`). Entries written by earlier builds may carry the
close reason `replaced`: the console wrote it before the kernel had checked
the new login, so a refused login could follow it, and the entry names no new
session.
`console_session_refused` and `console_refused` carry a reason from the list
in `CONSOLE_API.md`, or `uid not allowed`, `no credentials` and `bad request`
for a connection turned away before a request was read or one whose
arguments were not the method's.

The actor of `change_filed` is the requester's user id, of `change_signed`
and `change_confirm_signed` the signer's, of `change_applied` the
requester's, and of a deadline, a start or a hold `kernel`. `reason` on
`change_sign_refused` is one of the refusals of `changes sign`, or the card
reason (`pin`, `card`, `role`) with the card's fingerprint. On
`change_apply_refused` it is one of the refusals the apply checks give, in
their order (`CHANGE_REQUESTS.md`). `change_reverted` has `reason` `not
confirmed`, `operator`, `aborted`, `start` or `pointer not written`, and `late` true when the entry
was written after a hold. `change_revert_refused` has `reason` `not pending`
or `superseded`. A version of the settings counts only when the log holds
the `change_applied` or `console_emergency_disabled` entry that names its
`version_sha256`, and `change_applied` and `change_reverted` count only when
they carry a MAC.

## After a crash

A write cut short by a crash or power loss can leave the log ending in part
of a line, or in zero bytes. The next append, which every data plane start
makes, copies everything after the last whole entry to a new file beside the
log, `sovereign_audit.log.damaged-<UTC time>-<offset>` (mode 0600), cuts it
from the log, and records an `audit_tail_set_aside` entry with its size,
SHA-256 and that file name, chained to the last whole entry. Until then
`audit verify` reports `unreadable entry`. A damaged line with whole entries
after it is not touched, and the check keeps reporting it. If the copy cannot
be written, the log is left as it is and the append fails. A log held
append-only cannot be cut and needs an administrator (Making the file
append-only).

## When an entry cannot be written

A full disk or a log the kernel cannot open makes an append fail. The call
that needed the entry raises, or the command says that the change was made
and its record was not, so the failure is never silent. The kernel does not
start on a log it cannot write: the data plane's first act is an entry, and
`python -m core.kernel` exits with status 2.

Each failed append is also counted in `append-failed.json` beside the log
(mode 0600): how many, and the UTC times of the first and the last. It
holds nothing from the entries. If that file cannot be written either, the
process keeps the count itself until the log works again.

While entries are missing:

- the compliance report shows the count as `audit_appends_failed` and says
  `violations_detected`, and `get_status()` carries the same report;
- `audit verify` and `audit anchor` fail, naming the count and the time of
  the first failure.

The next append that holds the MAC key, which every kernel start makes,
first writes an `audit_appends_failed` entry with `count`, `first` and
`last`, and then its own. From then on the log itself shows that entries
are missing and from when, and the count is cleared. The entry always
carries a MAC. No alert is sent anywhere: watching the report or running
`audit verify` on a schedule is the operator's.

The gateway service stops taking requests at the first entry it cannot
write and records the stop in a `gateway_audit_failed` entry once the log
takes entries again (`GATEWAY.md`, When the audit log cannot be written).
For an OSError, the `audit_appends_failed` count includes the probes of that
service that failed, which the entry's `probes` squares; failures of another
kind are not counted there.

## What an entry holds

| Field | Meaning |
|-------|---------|
| `timestamp` | UTC, ISO 8601 |
| `action`, `actor`, `resource`, `details` | What happened, to what |
| `prev_hash` | `hash` of the entry before it; 64 zeros for the first |
| `key` | In a store with a keystore: the id of the audit key the entry is under. Absent in a store with one master key |
| `mac` | HMAC-SHA256 of the entry without `hash` and `mac` |
| `hash` | SHA-256 of the entry without `hash`, so it covers `mac` |

The MAC key is HKDF-SHA256 of the master key with info `ngari-audit-v1`. It is
separate from the keys Fernet derives for encryption, and it is never written
anywhere. In a store with a keystore the audit key is a key of its own (the
same bytes, for a store that was migrated), each keyed entry names it in
`key`, and it can be rotated (Rotating the audit key). `operator_auth` entries are recorded before the command may read the
key, and `esignature`,
`esignature_refused`, `agent_sponsored`, `agent_sponsor_refused` and the
agent suspension entries by commands that never read it, so they carry no
MAC; their hash and chain are
still checked, an `esignature` carries the card's own signature, and an
`agent_sponsored` entry names a manifest that carries one. Until a keyed entry follows them, they can be
rewritten without the key (What it cannot see). `operator_pinned`,
`operator_card_checked`, `roles_changed` and `operator_reactivated` carry a MAC
when the store has a key; one written before the store had a key, or by an
earlier version, has none. The cut-over of each of the four is the first line of
it that carries a MAC, or the `command_entries_keyed` entry that lists it. A
line of the four with no MAC before its cut-over verifies and counts as
written. After it, a line with no MAC fails `audit verify`, and the kernel,
posture, the console's people page and `audit verify-export` count it for
nothing; a line whose MAC an earlier line carried counts for nothing as well, so
a copy of a line neither forges nor denies. The kernel's first start on a
version that writes `command_entries_keyed` cuts over all four at once. Do not
run the commands of an earlier version on a store a later kernel has started:
the line they write has no MAC after the cut-over and fails `audit verify` for
good.

## Checking it

    python -m core.kernel audit verify [--anchor FILE [--node-key KEY.pem | --certificate CERT.pem]]
    python -m core.kernel audit anchor [--sign [--pin-file FILE]]

Both take `--data-dir` (default `$NGARI_DATA_DIR`), read the master key
through the configured provider to derive the MAC key, and append nothing.
Neither starts the kernel. On a `tpm2` install they need the TPM, as the
kernel does.
They read the log under a shared lock, which waits for an entry being
written to be complete; the kernel's appends wait while a check reads, so a
full check of a very large log on a running kernel holds its writes for that
long.

`audit verify` reads every line and stops at the first problem. It prints
`audit log OK: N entries verified` and exits 0, or prints the problem on
stderr and exits 1:

| Message | Cause |
|---------|-------|
| `unreadable entry` | A line that is not a JSON entry with a `hash`, is not UTF-8, or holds a field twice (JSON would keep the last, so the line could show one value and be hashed with another) |
| `broken chain at entry N` | `prev_hash` is not the previous entry's `hash`: an entry was removed, inserted or moved |
| `entry N does not match its hash` | The entry was edited |
| `entry N has a bad MAC` | The entry was rewritten without the master key, or with another key |
| `entry N (key_provider) has no MAC` | A start entry without a MAC; every data plane start writes one |
| `entry N has no MAC after keyed entries` | An entry without a MAC after entries that have one |
| `entry N (roles_changed) has no MAC after keyed entries of its kind` | The message names the action; here `roles_changed`. An `operator_pinned`, `operator_card_checked`, `roles_changed` or `operator_reactivated` entry without a MAC after a line of that action that has one, or after a `command_entries_keyed` entry |
| `entry N (command_entries_keyed) has no MAC` | A marker entry without a MAC |
| `N unkeyed entries from before the key are not attested; run audit adopt-legacy` | Entries from before the log had a key, with no keyed entry vouching for them (see After an upgrade) |
| `entry N attests history that is not there` | A `legacy_history` entry whose count or tail does not match the unkeyed entries before it, or a second one |

Exit status 2 means bad arguments. A key that cannot be loaded, or an anchor
file that cannot be read, exits 1 with the reason.

## Showing it

    python -m core.kernel audit show [--anchor FILE] [--action A]... [--actor U]
        [--since DATE] [--until DATE] [--json] [--unverified]

prints the audit trail for inspection (21 CFR 11.10(b)): one readable line
per entry, with its number in the log (the N in `audit verify`'s
messages), time, action, actor, resource and details, under a line saying
how many entries were verified and shown. `--json` prints the entries as
stored, one JSON line each, with no header; each parses to exactly the
entry that was hashed and checked. `--action` (repeatable),
`--actor`, `--since` and `--until` select entries; a date (`2026-10-31`)
means the whole UTC day, and a time (`2026-10-31T14:05:09Z`) is exact,
with `--until` showing entries before it.

The log is checked first, as `audit verify` does (with `--anchor` if
given), and only a log that passes is shown, exit 0. The bytes checked are
copied to an unnamed temporary file beside the log while the shared lock
is held, and printed from that copy after it is released, so what is shown
is exactly what was verified and a slow reader never holds up the kernel's
appends. A log that fails is not shown, exit 1, unless `--unverified` is
given: then it is shown whole, under a first line `NOT VERIFIED: <problem>`,
lines that are not entries as `N  unreadable line`, and the exit status is
still 1.

The kernel's compliance report runs the same check: `audit_integrity` is its
result and `audit_entries` the line count, both measured at call time. In one
kernel process, a repeat check hashes the bytes the last passing check
covered, and parses only what was added after them if those bytes are
unchanged; any change to them means a full check. The answer is the same
either way (100,000 entries: 2.4 s for the first check, 0.1 s for the next).

## After an upgrade

A log written before the kernel kept a MAC key (v0.1.0) holds entries with
no MAC. Nothing in the file can show they were there before the key rather
than written yesterday by someone without it, so they verify only once an
operator has vouched for them:

    python -m core.kernel audit adopt-legacy [--pin-file FILE]

checks every hash and link, then appends a keyed `legacy_history` entry
naming how many unkeyed entries there are (`entries`) and the hash of the
last one (`tail`).
From then on a rewrite of that history breaks the chain or contradicts the
entry. Until it is run, `audit verify` and the compliance report report the
log as not verified. Run it once, after confirming the old entries are what
you expect; it refuses a log whose hashes or links do not hold, and does
nothing on a log that has no unkeyed entries or is already attested.

It is the one audit command that writes to the log, and it is gated like a
key command (`PIV_CAC.md`): with `NGARI_OPERATOR_AUTH=card` the operator's
card signs for `audit adopt-legacy`, with a roles file the operator must
hold `admin`, and the `legacy_history` entry is recorded under that
operator. `audit verify`, `audit anchor` and `audit show` only read the log
and are not gated.

### Going back to v0.1.0

v0.1.0 reads the records a later kernel writes with the `file` provider, and
runs on its log. It appends its own entries as it always did, with a hash
and neither a link nor a MAC. A later kernel keys and links every entry it
writes from its first start, whether or not `audit adopt-legacy` has run, so
v0.1.0's entries after them are ones the chain cannot hold. From the first
of them, `audit verify` fails with `unchained entry N`, `audit adopt-legacy`
refuses the log, and no command repairs it. The later kernel still starts
and reads every record, and reports the log as not verified.

So the first start of a later kernel on a store is the step back from which
the log does not recover. Try an upgrade on a copy of the store, and go back
to v0.1.0 only by restoring a copy taken before the upgrade, which loses
what was written after it.

## Rotating the audit key

    python -m core.kernel keys rotate --purpose audit

For a store with a keystore (`KEY_PROVIDERS.md`). A new audit key becomes
the active one and every entry from then on is under it and names it. The
key that was active stays in the keystore, read-only, for as long as the
log is checked: a check looks up the key each entry names among the audit
keys the store holds. An entry that names no key is from before the store
had a keystore and is checked with the first of them.

The keys have an order, the order they were made in, and a log may only go
forward through it. An entry under an older key than the keyed entry
before it fails the check, so someone who holds an old audit key cannot add
an entry after the rotation, and cannot insert one before it without
breaking the chain of every entry that follows. The rotation itself shows
in the log as a `keystore_change` with the purpose `audit`, announced under
the old key and said done under the new one. An audit key is never retired
or destroyed.

A process that read the audit key before the running kernel rotated it,
such as a command waiting for a card PIN, would write its entry under the
old key after entries under the new one, and every later check would
fail. So before each append the keystore file on disk is read: when the
audit key it names as active is not the key the process holds, the append
is refused with "run the command again", and nothing is written. The
keystore decides, not a line of the log, because anyone who can write the
log can write a line that names any key id. While a keystore file is in
place, such a line does not stop an append or the kernel's start, and
`audit verify` reports it as a line that does not check. A trailing line
under a newer key of the process's ring does refuse the append when its
MAC checks under that key, and the line that ends the search must check
under its own key and every entry from the start of the window up to it
must link to the one before it, so a forged or copied line or block ends
nothing. Only the last 64 KiB of the log is searched: enough entries after
a genuine newer one push it out of view, and with an edited keystore the
old key then writes and `audit verify` reports it. A process that loaded the key before a rotation does
not hold the newer key, so it cannot verify the newer entry: if the
keystore file is edited back to name the old key, that process can still
write under it, and `audit verify` reports the entry. The keystore file is
not authenticated by the process, so this is not closed.

The rotation replaces the keystore before it writes an entry under the new
key, so no entry under the old key follows one under the new. In the
running kernel the rotation holds the append lock from its first record
until the new keys are adopted, so an append by another thread waits and
is written under the new key. If the new keystore is in place and cannot
be adopted, the kernel logs it and refuses every append until it is
restarted; the restart is the way out. A keystore file that cannot be
read, is not a keystore, or does not name exactly one active audit key refuses the
append with that reason, and so does a store with a keystore's audit key
and no keystore file in place (unless a first keystore waits as
`keystore.json.first`, where the last keyed entry of the log decides).
Only `keys restore` and `keys accept-keystore`, which put back an older
keystore on purpose, write under its key.

`audit verify` reports two more problems for such a store:
`entry N names an audit key this store does not hold`, when an entry's
`key` is not the id of an audit key in the keystore (the log is another
store's, or the keystore is an older one), and
`entry N is under an audit key that was replaced before it`.

What a rotation does not undo: whoever held the old key could have
rewritten entries from before the rotation while it was the key in use,
and can still cut the log back to a point before the rotation and continue
it under the old key together with an older copy of the keystore. Both show
only against an anchor or a signed checkpoint kept off the machine.

## What it cannot see

Removing entries from the end leaves a shorter log that still verifies.
Entries written after the last keyed one can also be edited, reordered or
removed and the chain rebuilt without the key: `keys`, `records` and
`agents` commands write `operator_auth`, `esignature`, `esignature_refused`,
`agent_sponsored` and `agent_sponsor_refused` without a MAC, as `audit export run` writes its
export entries, and nothing keyed
covers them until the next kernel start writes a `key_provider` entry on
top. Anyone holding the master key can also rewrite the whole log with
valid hashes and MACs, and on a `file` install that includes anyone who
can read `master.key`. All of these are caught only against an anchor
kept off the machine; take one after signing or changing operators.

The commands that pin an operator, record a card check, set roles or
reactivate an operator write their entries with a MAC. A line of these four
written before the store's cut-over counts with no MAC, so a person who could
append to the log then could have forged one, and a card check from before it
still counts. After the cut-over a line with no MAC fails `audit verify` and
counts for nothing, and a copy of a line that carries a MAC counts once.
Whoever holds the audit key (a shell as the kernel's user, root, and on a
`file` install anyone with a copy of the disk) can write these entries keyed. A
line removed from the middle of the log or moved fails `audit verify` and the
audit check of posture; the kernel's pin, card and role checks still count the
lines that are left. The same commands still write `operator_auth` and
`operator_pin_refused` with no MAC.

## Signed checkpoints

An anchor is only as good as the word of whoever presents it. A signed
checkpoint is an anchor that says which node made it and when, under that
node's signature:

    {"version": 1, "entries": 1204, "tail": "4db9...c96",
     "at": "2026-11-21T09:30:00Z", "node": "7f3a...e01", "signature": "3046..."}

The signing key is an ECDSA P-256 key held by the node's TPM, so signed
checkpoints need the `tpm2` key provider. The chip makes the key from its
own seed and a fixed template each time it is needed: nothing is stored in
the chip or on disk, and the private half never leaves it. `node` is the
SHA-256 of the public half. The node signs the SHA-256 of
`ngari-audit-checkpoint-v1`, a NUL byte and the checkpoint's canonical JSON
without `signature`.

    python -m core.kernel audit node-key > node.pem
    python -m core.kernel audit checkpoint > checkpoint-2026-11-21.json
    python -m core.kernel audit verify --anchor checkpoint-2026-11-21.json --node-key node.pem

1. Once, `audit node-key` prints the node's public key and its `node` line.
   Keep that file off the machine: it is the record every later check is
   made against.
2. `audit checkpoint` verifies the log, signs a checkpoint for it, keeps a
   copy in `audit/checkpoints/` and prints it. Copy it off the machine as
   an anchor is copied.
3. `audit verify --anchor FILE --node-key node.pem` checks the signature
   against the key on record, then the log against the checkpoint. A
   checkpoint is never taken on its own word: without `--node-key` it is
   refused, and a plain anchor given with `--node-key` is refused as not
   signed.

A running kernel also makes checkpoints itself: after
`NGARI_AUDIT_CHECKPOINT_ENTRIES` entries (default 1000), after
`NGARI_AUDIT_CHECKPOINT_MINUTES` minutes in which anything was written
(default 60), and when it stops; 0 turns one of the first two off. Each is
kept in `audit/checkpoints/` and recorded as an `audit_checkpoint` entry
with the file name as its resource and `entries`, `tail` and `node`, and the
checkpoint settings the kernel runs with as `interval_minutes` and
`interval_entries` (under the entry's MAC, so that a command line check judges the
checkpoint's age by the kernel's interval, not its own). Entries made by the
`audit checkpoint` command, and older ones, hold no interval. Only a
log that verifies is signed for. A checkpoint that cannot be made (the TPM
does not answer, the log fails its check) is recorded as
`audit_checkpoint_failed` with the kind of error as `reason`, counted in
the compliance report, and the kernel goes on. The report's
`audit_checkpoints` says whether this node signs them, how many failed, how
many ticks were skipped, which was last and how old it is. A checkpoint holds
the log's exclusive lock briefly, to write what waits to be written ahead of it
and to add its entry, and not while it checks the log or signs. This process's
own appends wait on its append lock from the check through the entry, so they
cannot move the log under it. The entry is added only when nothing was appended
since the check and nothing waits to be written ahead of it, so it is the entry
after the ones its anchor counts, and an entry added after the check is never
signed over. A log that another process keeps changing through three attempts
skips that tick: a warning, no `audit_checkpoint_failed`, and the skips are
recorded as one `audit_checkpoint_skipped` entry with `count`, `first` and
`last`, at most once in 10 minutes, and again when a checkpoint is made and when
the kernel stops. The tick after a skip holds the exclusive lock from the start
to the entry: it hashes again the bytes the last check covered (a bounded cost,
paid under the lock and only after a skip), checks the entries after them, signs
and adds the entry, so it lands whoever appends. A log
that has grown since the last checkpoint, by this process or another, makes one
due after the interval. The audit log check of the posture command fails when the
newest signed checkpoint beside the log is older than 3 checkpoint intervals
(`NGARI_AUDIT_CHECKPOINT_MINUTES`) and entries follow it, however many (the
entries are counted against the entries the checkpoint counts, not found by
reading the log). A node that signs checkpoints and has none is unverified. The
command line reads the node's public key through the key provider, once, as
`audit verify` does, checks the signatures, the log's length and the tails, and
passes when the newest checkpoint is in time by the interval of its own
environment; it is unverified when that checkpoint is late, since the interval
is the kernel's setting, and when the node's key cannot be read. With checkpoints by time turned off the check is unverified, or fails
when checkpoints by count are off too. The check also fails when the log has fewer entries than a signed
checkpoint counts, when entry N of the log is not the one a checkpoint's tail names,
and when a checkpoint is signed more than an hour ahead of the clock (from 5 minutes to an hour ahead it is unverified, until real time passes it). After a
legitimate restore of an older log it fails "shorter" until the log grows past
the old count, and a checkpoint signed an hour or more ahead of the clock keeps
failing it after the clock is corrected. The way back is a command:

    python -m core.kernel audit checkpoint --set-aside-older [--apply] [--pin-file FILE]

With no `--apply` it lists the signed checkpoint files that count more entries
than the log holds, whose tail is not the hash of the entry they count (a
restored log that has grown past the old counts), or that are signed an hour or
more ahead of the clock, each with its SHA-256, and changes nothing. A
checkpoint that matches the log is never listed. With `--apply` it writes a keyed
`audit_checkpoints_set_aside` entry first (the resource is the new folder's
name; the details are `count` and `files`, each with `name`, `sha256`,
`entries` and `why`), then moves the files into a dated folder,
`audit/checkpoints/set-aside-<time>`, beside the others. Nothing is deleted. A
file whose signature does not check against the node's key is named and left
where it is; a log that fails its check is refused; when the entry cannot be
written nothing is moved. The posture rules for a log shorter than a
checkpoint, for a tail that is not its entry's hash and for a checkpoint signed
ahead then judge the checkpoints that remain, and `audit checkpoint` makes a
new one. While the log holds such an entry, the audit log check of posture
names the latest one in its reason, with its time, the operator and the number
of files, so that a reviewer always sees that checkpoint files were set aside. With `NGARI_OPERATOR_AUTH=card`
the card signs for `--apply` as `audit checkpoint-set-aside`, which needs the
`admin` role. `audit checkpoint` makes one the same way and says to run it again when
the log keeps changing. Copying them off the machine is still the operator's.

What a kept checkpoint shows: a log cut short, a log replaced with an older
copy, a log rewritten up to that point, a checkpoint edited after it was
signed, and one made by another machine. What it does not: someone who can
use the node's own TPM can have a new checkpoint signed for a log they
rewrote, as the key has no password of its own. A cleared TPM or a
replaced board is a new node with a new key. A node on the `file` provider
has no such key and makes no signed checkpoint; an operator's card can sign
its anchors instead (Anchors signed by a card, below).

## Checking an exported copy

    python -m core.kernel audit verify-export FILE [--node-key node.pem (--checkpoint FILE | --checkpoint-dir DIR)] [--partial] [--require-checkpoint] [--no-anchor] [--hostname NAME]

`audit verify-export` checks the copy of the log a receiver kept from the
audit export (`SIEM_EXPORT.md`), without the audit key and on any machine:
hashes, links, gaps, duplicates, order, and the signed checkpoints above
against `node.pem`. It does not check MACs, which only `audit verify` on the
node can, but it reports a pin, card check, role change or reactivation with no
`mac` field that follows a line of its action that has one, or a
`command_entries_keyed` entry that lists it (the finding keyless_command). Exit status 0 verified and anchored by a signed checkpoint, 1
findings, 2 cannot check, 3 consistent but not anchored. The words it
reports and what it shows are in `SIEM_EXPORT.md`, Checking an export.

## Anchors signed by a card

For a machine with no TPM, a named operator's PIV/CAC card signs the anchor:

    python -m core.kernel audit anchor --sign > anchor-2026-11-21.json
    python -m core.kernel audit verify --anchor anchor-2026-11-21.json --certificate jdoe.pem

`audit anchor --sign` verifies the log, takes its anchor, and has the card
in the reader sign it with its PIN (from `--pin-file` or the terminal). The
card's certificate must be pinned, named, valid and not idle, as for an
electronic signature (`PIV_CAC.md`); no role is needed. It prints:

    {"version": 1, "entries": 1204, "tail": "4db9...c96", "user": "jdoe",
     "name": "Jane Doe", "fingerprint": "7f3a...e01",
     "signed_at": "2026-11-21T09:30:00Z", "nonce": "...", "signature": "3045..."}

The card signs `ngari-audit-anchor-v1` and every field but the signature,
each separated by a NUL byte. The signing is recorded as
`audit_anchor_signed` (actor the operator's user id; details `entries`,
`tail`, `fingerprint`, `signed_at`), and a refusal as `audit_anchor_refused`
(actor the card's fingerprint, or `unknown`; detail `reason`), both keyed.

`audit verify --anchor` and `audit show --anchor` check the signature
before they check the log against the anchor. They check it against the
certificate `--certificate` names, which must be the one the anchor was
signed with, and without that option against the certificate pinned on the
machine with that fingerprint, or one in `operators/retired/`. A card signs
whatever its holder asks, so against a pinned or retired certificate the
user id and name the anchor carries must be the ones the operator file
beside it gives that certificate; an anchor that names anyone else, or a
certificate no operator file names, is refused. Against a certificate given
with `--certificate`, whose holder the checker knows, the name is shown as
the signer's own claim. The output says who signed and which of these it
was checked against. Keep the operator's certificate off the machine with
the anchors: someone who controls the machine can rewrite its operator
files and pin a certificate of their own, and only a check against a
certificate kept elsewhere tells the two apart. A changed field, another
card's signature and a certificate that is not the anchor's are each
refused.

## Making the file append-only

Linux can hold a file append-only: nobody, the owner included, can edit it
in place, cut it, remove it, rename it or put another file in its place,
until an administrator clears the flag. The kernel only ever appends to
its log, so the flag can be set on it once the log exists:

    sudo chattr +a "$NGARI_DATA_DIR/sovereign/audit/sovereign_audit.log"
    lsattr "$NGARI_DATA_DIR/sovereign/audit/sovereign_audit.log"

Setting and clearing it needs root (the capability CAP_LINUX_IMMUTABLE),
which is the point: code running as the kernel's user, with or without the
master key, can then add entries and change none. The compliance report
shows the flag as `audit_append_only`, read from the file system each time:
`true`, `false`, or `null` where the file system cannot say. ext4, XFS,
Btrfs and tmpfs have the flag; a file system without it refuses `chattr`.

Two things it does not do. It does not stop someone who can rename the
`audit` directory itself from starting a new log beside the old one; that
shows as a log that does not match its anchor. And root can clear it.

One repair needs the flag cleared. After a crash that leaves part of a line
at the end (After a crash), the kernel cuts those bytes from the log, which
an append-only file refuses. The append then fails, saying the log is
append-only and how many bytes are in the way, no copy is left behind, and
the kernel does not start. An administrator clears the flag, starts the
kernel, whose first entry sets the bytes aside and records that, and sets
the flag again; it can be set while the kernel runs:

    sudo chattr -a "$NGARI_DATA_DIR/sovereign/audit/sovereign_audit.log"
    python -m core.kernel
    sudo chattr +a "$NGARI_DATA_DIR/sovereign/audit/sovereign_audit.log"

`audit verify` reports the damaged end before the repair and passes after
it. It changes nothing itself.

## Keeping an anchor

`audit anchor` verifies the log, then prints the entry count and the hash of
the last entry:

    {"entries": 5, "tail": "4db94a89...c96"}

1. `python -m core.kernel audit anchor > anchor-2026-10-28.json` and copy the
   file off the machine, to another host or removable media.
2. Later, `python -m core.kernel audit verify --anchor anchor-2026-10-28.json`.

The log may have grown since. It fails with `log has N entries, the anchor
recorded M` if it is shorter, and with `entry M is not the one the anchor
recorded` if entry M differs from what the anchor recorded, which is what a
rewrite up to that point produces. Take a new anchor as often as losing the
entries since the last one would matter.
