# Audit export

`core/kernel/data_plane/ocsf.py` turns one audit log entry (`AUDIT_LOG.md`)
into one event in the Open Cybersecurity Schema Framework (OCSF), version
1.10.0. The local exporter (`SIEM_EXPORT.md`) and the receiver's check
(`audit verify-export`) call `to_ocsf`: the exporter sends each event in a
syslog message to a receiver on this machine, and the check rebuilds each
event from its entry to compare.

## What the mapper does

`to_ocsf(entry, sequence=None, hostname="localhost")` takes the JSON object
one line of `sovereign_audit.log` holds and returns the event as a dict. It
is a pure function: it reads no file, clock or environment, does not change
the entry, and gives the same event for the same arguments. `sequence` is
the entry's number in the log and `hostname` the machine that wrote it; the
entry holds neither, so the caller gives them.

It refuses, with an `OcsfError` whose text is constant and holds nothing
from the entry, and raises nothing else:

- anything that is not an entry the kernel writes: not an object, a field
  missing or of the wrong type, or a field the kernel never writes
  (`not an audit entry`);
- a `timestamp` that is not a UTC ISO 8601 time as the kernel writes it,
  such as `2026-11-25T14:48:54.344690+00:00`: a fraction of 1 to 6 digits or
  none, then `+00:00` or a final `Z` (`malformed timestamp`);
- a `sequence` that is not a whole number from 1 to 2^63 - 1 (`malformed
  sequence`), or a `hostname` that is not a host name as RFC 1123 writes
  one (`malformed hostname`): ASCII labels of letters, digits and inner
  hyphens, 1 to 63 bytes each, joined by dots, at most 253 bytes, or 254
  with the final dot. A space, a control character or an underscore is
  refused. OCSF's `hostname_t` is a plain string with no pattern of its
  own, so this is the mapper's check, not the schema's.

An entry with no `prev_hash`, as v0.1.0 wrote them with no link
(`AUDIT_LOG.md`, After an upgrade), is mapped, with
`unmapped.ngari.unchained` true. An action the mapper does not know is not
refused (Actions with no class, below).

## What an event holds

| Field | Value |
|-------|-------|
| `class_uid`, `class_name`, `category_uid`, `category_name` | The class from the table below and its name; the category is the class divided by 1000 |
| `activity_id`, `activity_name` | From the table below; the name is the schema's, or the action itself for Other 99, as OCSF requires |
| `type_uid` | `class_uid` * 100 + `activity_id`, as OCSF requires |
| `severity_id`, `status_id` | From the table below |
| `time` | The entry's `timestamp` in milliseconds since 1970-01-01 UTC |
| `message` | A set sentence for the action, filled in from the entry's actor, resource and named details |
| `metadata` | `version` `1.10.0`; `product` `ns-bos-kernel` and the version constant `PRODUCT_VERSION`, `0.1.0` (a test holds it equal to the kernel's `VERSION`; `audit verify-export` accepts an event that names another version); `log_name` `sovereign_audit`; `event_code` the action; `uid` the entry's `hash`; `original_time` the `timestamp`; `sequence` when given |
| `actor` | `user.uid` the entry's actor |
| `src_endpoint` | `hostname` as given, for the classes that define it: Event Log Activity, Authentication, Authorize Session, Entity Management, User Management, API Activity and Datastore Activity. Application Lifecycle and Base Event define none, so their events carry it as `unmapped.ngari.hostname` |
| `unmapped.ngari` | `hash`, `prev_hash` (or `unchained`), `mac` and `key` when the entry has them, `resource`, `details`, and `hostname` for a class with no `src_endpoint` |
| `raw_data` | The entry as the kernel serialises it: `json.dumps` of the entry, which is the line the log holds |

Each class also gets what it requires and what its at-least-one constraint
asks for, from values the entry makes true:

| Class | Added |
|-------|-------|
| Event Log Activity 1008 | `log_name` `sovereign_audit` |
| Authentication 3002 | `user.uid` the actor; `service.name` `ns-bos-kernel`, the program the operator's card was checked for |
| Authorize Session 3003 | `user` the agent (`type` `agent`); `privileges` the manifest list and target of the request |
| Entity Management 3004 | `entity` the agent: `uid` for `agent_registered` and `agent_state_changed`, whose resource is the agent id, `name` otherwise |
| User Management 3007 | `user.uid` the operator the entry names |
| Application Lifecycle 6002 | `application.name` `ns-bos-kernel` |
| API Activity 6003 | `api.operation`: the entry's resource for `agent_denied`, `agent_would_deny` and `agent_grant_used` (the manifest list, or `register`, `act` or `run` for a refused registration, an agent that may not act and a queued task), `tools` for `tool_permitted`, `publish` for `event_published`, the action otherwise; `resources` `[{name: resource}]` for every other action of the class (the tool, topic or task the entry names), and for those three actions `details.target` only when it is text, otherwise none; for the four policy decisions `action_id` and `disposition_id`: Denied 2 and Blocked 2 for `agent_denied`, Allowed 1 and Allowed 1 for the others |
| Datastore Activity 6005 | `databucket` (`type` `kernel store`) named for the store: `records`, `agent state`, `digital twin` or `messages` |

The ids, the required attributes and the constraints are copied into the
module from the 1.10.0 schema (schema.ocsf.io, fetched 2026-11-25), so the
mapper needs no network. Attributes a class requires only under an OCSF
profile (`cloud`, `osint`) are not sent: the event declares no profile.
There is no `device` object: the machine is in `src_endpoint`.

Every string in the event but `raw_data` is escaped and bounded. A backslash
is doubled, and these are written as a `\u` escape, or `\U` and eight
hex digits above U+FFFF: control characters (newline, carriage return,
escape, DEL and the rest), format characters (such as
a direction override or a zero-width space), lone surrogates, private-use
characters, line and paragraph separators, every space but the plain one
(such as U+00A0) and the Hangul fillers, which draw nothing. No string holds
a newline or a terminal escape sequence. Combining marks and variation
selectors are kept, since names are written with them. The message is cut
at 1024 bytes of JSON, each field it shows at 128 and any other string at
256. No set sentence with its fields cut at 128 reaches 1024 bytes, so
the message cut is a bound that no entry meets today.

`unmapped.ngari.details` is a bounded view: at most 64 items of each object
or list, an object or list at the 8th level of nesting or deeper shown as
`-` (the `details` object itself is the first level), an integer outside 64
bits as `-`, NaN and the infinities as their names (JSON has none), and two
keys that come out the same (`1` and `"1"`, or two cut at 256 bytes) kept
apart by a `~2` suffix. `raw_data` holds the entry whole. It is JSON text
with every non-ASCII and control character escaped, as the log line is.

`raw_data` lets a receiver check the entry: parse it, drop `hash`, dump it
with sorted keys and the default separators, and its SHA-256 is the entry's
`hash`. Each `prev_hash` is the `hash` of the entry ahead of it, so a
receiver that has every event from the first one on can check order and
completeness.

## Size

An event's compact JSON is at most 8192 bytes. RFC 5425 receivers must accept
2048 octets and should accept 8192; with `raw_data` an event is usually
larger than 2048, so a receiver that keeps only 2048 cuts it. An event over
8192 drops `raw_data`, then `unmapped.ngari.details` if it is still over,
and says so with `metadata.is_truncated` true and
`metadata.untruncated_size`, the full size in kilobytes (1024 bytes, rounded
up), the unit OCSF gives it. An entry holding a value JSON cannot write has
no stored line either: its event has no `raw_data` and is marked truncated.
The hashes always stay. A receiver cannot recompute the hash of an event
that lost its `raw_data`.

The 8192 bytes are the event's. A whole message is at most 8541 bytes: a
header of at most 346 bytes (What the transport gets, below), the 3-byte
byte order mark and the event. A receiver that accepts exactly 8192 octets
can cut an event of full size.

## The mapping

Every action `AUDIT_LOG.md` names is in this table, and a test holds the
table to the code both ways. Where an action can take more than one value
the cell lists each; the first is what it takes unless its details decide:

- `roles_changed` is Assign Roles when roles were only added, Remove Roles
  when they were only taken away, and Other otherwise;
- `agent_registered` is Update when its `outcome` is `updated`;
- `operator_auth` is Success when its `ok` is true, Failure with Medium
  severity when it is false, and Unknown when `ok` is absent or is anything
  but true or false;
- `console_test_login` is Failure with Medium severity when its `ok` is
  false, and Success with Informational severity otherwise, with `ok` absent
  or not a boolean too (the kernel always writes it);
- `gateway_key_revoked` is Medium when its `reason` is `reuse`;
- `gateway_call` is Failure when its `outcome` is `client gone`, Low and
  Failure when `refused`, and Medium and Failure when `engine failed` or
  `timeout`;
- `intake_finding` is Medium and Failure when its `outcome` is `held`, Low
  when `flagged`, and Low and Failure when `refused`;
- `api_call` is Low and Failure when its `outcome` is `refused`, `failed` or
  `result withheld`;
- `key_provider` with `ok` false, and `keystore_change` with the reason
  `not completed`, are Failure with Medium severity;
- `keystore_accepted` with audit keys in `audit_keys_lost` is High;
- `records_rewritten` and `state_rewritten` with `unreadable` above 0 are
  Medium.

| Action | Class | Activity | Severity | Status |
|--------|-------|----------|----------|--------|
| `kernel_started` | Application Lifecycle 6002 | Start 3 | Informational 1 | Success 1 |
| `kernel_stopped` | Application Lifecycle 6002 | Stop 4 | Informational 1 | Success 1 |
| `key_provider` | Application Lifecycle 6002 | Start 3 | Informational 1, Medium 3 | Success 1, Failure 2 |
| `store_encrypted` | Datastore Activity 6005 | Write 5 | Informational 1 | Success 1 |
| `retrieve_decrypted` | Datastore Activity 6005 | Read 1 | Informational 1 | Success 1 |
| `delete` | Datastore Activity 6005 | Delete 7 | Informational 1 | Success 1 |
| `state_encrypted` | Datastore Activity 6005 | Encrypt 9 | Informational 1 | Success 1 |
| `state_decrypted` | Datastore Activity 6005 | Decrypt 10 | Informational 1 | Success 1 |
| `twin_updated` | Datastore Activity 6005 | Update 2 | Informational 1 | Success 1 |
| `retention_expired` | Datastore Activity 6005 | Delete 7 | Informational 1 | Success 1 |
| `operator_auth` | Authentication 3002 | Logon 1 | Informational 1, Medium 3 | Success 1, Failure 2, Unknown 0 |
| `operator_pinned` | User Management 3007 | Create 1 | Informational 1 | Success 1 |
| `operator_reactivated` | User Management 3007 | Enable 4 | Informational 1 | Success 1 |
| `operator_card_checked` | User Management 3007 | Other 99 | Informational 1 | Success 1 |
| `operator_pin_refused` | User Management 3007 | Create 1 | Low 2 | Failure 2 |
| `roles_changed` | User Management 3007 | Other 99, Assign Roles 16, Remove Roles 17 | Informational 1 | Success 1 |
| `agent_registered` | Entity Management 3004 | Enroll 6, Update 3 | Informational 1 | Success 1 |
| `agent_state_changed` | Entity Management 3004 | Update 3 | Informational 1 | Success 1 |
| `agent_sponsored` | Entity Management 3004 | Create 1 | Informational 1 | Success 1 |
| `agent_sponsor_refused` | Entity Management 3004 | Create 1 | Low 2 | Failure 2 |
| `agent_suspended` | Entity Management 3004 | Suspend 12 | Informational 1 | Success 1 |
| `agent_suspend_refused` | Entity Management 3004 | Suspend 12 | Low 2 | Failure 2 |
| `agent_resumed` | Entity Management 3004 | Resume 13 | Informational 1 | Success 1 |
| `agent_resume_refused` | Entity Management 3004 | Resume 13 | Low 2 | Failure 2 |
| `agent_request_approved` | Authorize Session 3003 | Assign Privileges 1 | Informational 1 | Success 1 |
| `agent_request_denied` | Authorize Session 3003 | Assign Privileges 1 | Low 2 | Failure 2 |
| `agent_denied` | API Activity 6003 | Other 99 | Low 2 | Failure 2 |
| `agent_would_deny` | API Activity 6003 | Other 99 | Medium 3 | Success 1 |
| `agent_grant_used` | API Activity 6003 | Other 99 | Informational 1 | Success 1 |
| `tool_permitted` | API Activity 6003 | Other 99 | Informational 1 | Success 1 |
| `api_call` | API Activity 6003 | Other 99 | Informational 1, Low 2 | Success 1, Failure 2 |
| `api_refused` | API Activity 6003 | Other 99 | Low 2 | Failure 2 |
| `task_created` | API Activity 6003 | Create 1 | Informational 1 | Success 1 |
| `task_state_changed` | API Activity 6003 | Update 3 | Informational 1 | Success 1 |
| `event_published` | API Activity 6003 | Create 1 | Informational 1 | Success 1 |
| `audit_checkpoint` | Event Log Activity 1008 | Other 99 | Informational 1 | Success 1 |
| `audit_checkpoint_failed` | Event Log Activity 1008 | Other 99 | High 4 | Failure 2 |
| `audit_checkpoint_skipped` | Event Log Activity 1008 | Other 99 | Medium 3 | Failure 2 |
| `audit_anchor_signed` | Event Log Activity 1008 | Other 99 | Informational 1 | Success 1 |
| `audit_anchor_refused` | Event Log Activity 1008 | Other 99 | Low 2 | Failure 2 |
| `audit_tail_set_aside` | Event Log Activity 1008 | Archive 4 | Medium 3 | Success 1 |
| `legacy_history` | Event Log Activity 1008 | Other 99 | Informational 1 | Success 1 |
| `audit_appends_failed` | Event Log Activity 1008 | Other 99 | High 4 | Failure 2 |
| `gateway_audit_failed` | Event Log Activity 1008 | Other 99 | High 4 | Failure 2 |
| `command_entries_keyed` | Event Log Activity 1008 | Other 99 | Informational 1 | Success 1 |
| `tick_skipped` | Event Log Activity 1008 | Other 99 | Medium 3 | Failure 2 |
| `key_migrated` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `keystore_change` | Base Event 0 | Other 99 | Informational 1, Medium 3 | Success 1, Failure 2 |
| `key_rotation_failed` | Base Event 0 | Other 99 | High 4 | Failure 2 |
| `recovery_exported` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `key_restored` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `keystore_accepted` | Base Event 0 | Other 99 | Informational 1, High 4 | Success 1 |
| `records_rewritten` | Base Event 0 | Other 99 | Informational 1, Medium 3 | Success 1 |
| `state_rewritten` | Base Event 0 | Other 99 | Informational 1, Medium 3 | Success 1 |
| `esignature` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `esignature_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `agent_approval_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `model_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `model_key_missing` | Base Event 0 | Other 99 | High 4 | Failure 2 |
| `output_check_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `gateway_key_minted` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `gateway_key_renewed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `gateway_key_revoked` | Base Event 0 | Other 99 | Informational 1, Medium 3 | Success 1 |
| `gateway_key_mint_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `gateway_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `gateway_started` | Application Lifecycle 6002 | Start 3 | Informational 1 | Success 1 |
| `gateway_stopped` | Application Lifecycle 6002 | Stop 4 | Informational 1 | Success 1 |
| `gateway_models_listed` | API Activity 6003 | Other 99 | Informational 1 | Success 1 |
| `gateway_request` | API Activity 6003 | Other 99 | Informational 1 | Success 1 |
| `gateway_call` | API Activity 6003 | Other 99 | Informational 1, Low 2, Medium 3 | Success 1, Failure 2 |
| `gateway_meter_rebuilt` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `gateway_tool_removed` | Base Event 0 | Other 99 | Medium 3 | Failure 2 |
| `intake_received` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `intake_finding` | Base Event 0 | Other 99 | Informational 1, Low 2, Medium 3 | Success 1, Failure 2 |
| `intake_held` | Base Event 0 | Other 99 | Medium 3 | Failure 2 |
| `intake_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `intake_rebuilt` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `runaway_tripped` | Base Event 0 | Other 99 | Medium 3 | Failure 2 |
| `runaway_released` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `runaway_release_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `held_task_ended` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `held_task_end_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `node_id_created` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_filed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_signed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_sign_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `change_applied` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_apply_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `change_confirm_signed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_confirm_code_issued` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_confirmed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_confirm_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `change_reverted` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `change_revert_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `change_superseded` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_cancelled` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_expired` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_withdraw_signed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_withdrawn` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `change_abort_requested` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_emergency_disabled` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `console_first_grant_acknowledged` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_held` | Base Event 0 | Other 99 | Medium 3 | Failure 2 |
| `console_current_set_aside` | Base Event 0 | Other 99 | Medium 3 | Failure 2 |
| `console_crl_imported` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_crl_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `console_clock_acknowledged` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `console_started` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_stopped` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `console_session_opened` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_session_refused` | Base Event 0 | Other 99 | Low 2 | Failure 2 |
| `console_session_closed` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_reads` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_export` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_audit_verified` | Base Event 0 | Other 99 | Informational 1 | Success 1 |
| `console_test_login_enabled` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `console_test_login_disabled` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `console_test_login` | Base Event 0 | Other 99 | Informational 1, Medium 3 | Success 1, Failure 2 |
| `console_test_login_active` | Base Event 0 | Other 99 | Medium 3 | Success 1 |
| `audit_targets_changed` | Event Log Activity 1008 | Other 99 | Informational 1 | Success 1 |
| `audit_checkpoints_set_aside` | Event Log Activity 1008 | Other 99 | Medium 3 | Success 1 |
| `audit_export_started` | Event Log Activity 1008 | Export 3 | Informational 1 | Success 1 |
| `audit_export_failed` | Event Log Activity 1008 | Export 3 | High 4 | Failure 2 |
| `audit_export_resumed` | Event Log Activity 1008 | Export 3 | Informational 1 | Success 1 |
| `audit_export_stopped` | Event Log Activity 1008 | Export 3 | Informational 1 | Success 1 |

## Actions with no class

OCSF 1.10.0 has no class for keys, key stores, electronic signatures,
model checks, tool call checks, gateway keys, file intake, the runaway guard or the console's settings, and an approval refused names no privilege for Authorize
Session, so `key_migrated`, `keystore_change`, `key_rotation_failed`,
`recovery_exported`, `key_restored`, `keystore_accepted`,
`records_rewritten`, `state_rewritten`, `esignature`, `esignature_refused`,
`agent_approval_refused`, `model_refused`, `model_key_missing`,
`output_check_refused`, `gateway_key_minted`, `gateway_key_renewed`,
`gateway_key_revoked`, `gateway_key_mint_refused`, `gateway_refused`,
`gateway_tool_removed`, `gateway_meter_rebuilt`, `intake_received`, `intake_finding`, `intake_held`, `intake_refused`,
`intake_rebuilt`, `runaway_tripped`, `runaway_released`,
`runaway_release_refused`, `held_task_ended`, `held_task_end_refused`,
`node_id_created`, `change_filed`,
`change_signed`, `change_sign_refused`, `change_applied`,
`change_apply_refused`, `change_confirm_signed`,
`change_confirm_code_issued`, `change_confirmed`, `change_confirm_refused`,
`change_reverted`, `change_revert_refused`, `change_superseded`,
`change_cancelled`, `change_expired`, `change_withdraw_signed`,
`change_withdrawn`, `change_abort_requested`, `console_emergency_disabled`,
`console_first_grant_acknowledged`, `console_held`,
`console_current_set_aside`, `console_crl_imported`, `console_crl_refused`,
`console_clock_acknowledged`, `console_started`, `console_stopped`,
`console_refused`, `console_session_opened`, `console_session_refused`,
`console_session_closed`, `console_reads`, `console_export`,
`console_audit_verified`, `console_test_login_enabled`,
`console_test_login_disabled`, `console_test_login` and
`console_test_login_active` go as Base Event 0 with activity Other 99, and everything the entry holds is in
`unmapped` and `raw_data`. API Activity is the closest class for an agent
policy decision, and holds `agent_denied`, `agent_would_deny`,
`agent_grant_used`, `tool_permitted`, `api_call`, `api_refused`,
`gateway_models_listed`, `gateway_request`, `gateway_call` and the task
and event entries. Event
Log Activity's Export and Archive mean a copy of the log itself, so a signed
checkpoint or anchor is Other 99 (`audit verify-export` accepts `interval_minutes` and `interval_entries` in the entry that records a checkpoint, as `SIEM_EXPORT.md` says); only `audit_tail_set_aside`, which copies
the damaged end of the log to a file of its own, is Archive, and the
entries of the export, which copies the log to a receiver, are Export.
`audit_targets_changed` sets where that copy goes and is Other 99. The two
identity classes 1.10.0 marks deprecated, Account Change 3001 and User
Access Management 3005, are not used.

An action the table does not hold, such as one a later kernel writes, is
sent as Base Event 0 with activity, severity and status Unknown 0, the
message `an audit entry of an action this mapper does not know`, and the action
in `metadata.event_code`. It is never dropped and never refused.

## What leaves the machine with an event

Entries hold no payloads: no record values, task arguments or results,
message bodies, prompts, memory or twin values (`AUDIT_LOG.md`, Kernel
entries). The message shows only the actor, the resource and the details
its set sentence names. Detail names such as `payload` or `password` in a
hand-made entry reach `unmapped` and `raw_data` only.

Entries do hold identity data and names, and the mapper copies every one of
them into `unmapped.ngari` and `raw_data`. Redaction at write time
(`PII_REDACTION.md`) covers the resource and the details, not the actor.
They are:

- the `actor` of every entry: operator user ids, card certificate
  fingerprints, `agent:<name>`;
- the client address: `source` in the details of `console_test_login`, of
  the console session entries and of `console_session_refused`, and the
  `uid N` that `console_refused` gives;
- operator identity: `operator_pinned` `name`, `fingerprint`, `replaces` and
  `person`, and its resource, the user id; `operator_auth` `subject`, `name`,
  `fingerprint` and `role`; `roles_changed` and `operator_reactivated`, the
  user id; `sponsor` and `approved_by` in kernel entries;
- signatures: `esignature` `name`, `fingerprint`, `signed_at`, `nonce`, the
  card's `signature` and `file`; the `fingerprint` of `agent_sponsored`,
  `agent_suspended`, `agent_resumed`, `agent_request_approved`,
  `agent_request_denied` and `audit_anchor_signed`;
- change requests: the user ids and certificate fingerprints of the signers
  and requester in the change entries, and the text of who witnessed a first
  console role grant (`AUDIT_LOG.md`, Console entries);
- paths and file names: the `recovery_exported` bundle path (its resource,
  so also `unmapped.ngari.resource`), `key_restored` `set_aside`,
  `key_migrated` `tcti`, the `audit_tail_set_aside` and `audit_checkpoint`
  file names;
- key ids: `keystore_change` `key`, `keystore_accepted` `audit_keys_lost`,
  the entry's own `key`;
- names the kernel works with: agent names, data key names, topics and
  their files, task action names, tool names, model names and twin keys.

Nothing is removed from these. No setting replaces data key names,
topics, agent names, task action names, tool names, model names, twin keys
or paths with pseudonyms. Operator identity, user ids, person names and
fingerprints leave the machine with each event in any case.

The exporter (`SIEM_EXPORT.md`) applies no field filter: each of these
goes to its target with every event. Its target is on this machine.

## What a receiver cannot check

- The MAC. `mac` is carried, but it is HMAC-SHA256 under the audit key,
  which never leaves the machine: whoever holds that key can write a valid
  MAC for any entry, so giving it out would let the receiver forge
  entries. The receiver checks the hashes and links; `audit verify` on the
  machine checks the MACs.
- A rewrite. Entries not yet sent can be rewritten by whoever holds the
  master key (`AUDIT_LOG.md`, What it cannot see).

`audit verify-export` (`SIEM_EXPORT.md`, Checking an export) checks what a
receiver can.

## What the transport gets

The exporter (`SIEM_EXPORT.md`) calls `to_ocsf(entry, sequence=N,
hostname=H)` with the entry's number in the log and the host name its
target names, and sends the event as the MSG of one RFC 5424 message. It
takes from the event its `severity_id`, for the syslog severity, and
nothing else; the MSGID is the entry's action and the TIMESTAMP its
`timestamp`. The event's compact JSON, at most 8192 bytes (Size, above),
goes as it is. An entry the mapper refuses stops the export: it is never
skipped.

A message is the header, a UTF-8 byte order mark and the event, as compact
ASCII JSON. The header is facility 13 (log audit) with the severity taken
from `severity_id`: 1 gives syslog severity 6, 2 gives 5, 3 gives 4 and 4
gives 3, and 0 gives 6, version 1, the timestamp, the host name, APP-NAME
`ns-bos-kernel`, PROCID `-`, the MSGID (the action, or `-` when it is not
1 to 32 printable ASCII characters) and STRUCTURED-DATA `-`. On a stream the
message is framed by octet counting (RFC 6587); a Unix datagram socket takes
one message to a datagram.

While there is nothing new to send, the exporter sends a heartbeat every
300 seconds: an Event Log Activity event with activity Other 99, the MSGID
`audit_export_heartbeat` and a message naming the last entry sent, with no
`metadata.uid` and no `metadata.sequence`. It is not an audit entry and is
not written to the log.

## What does not exist yet

There is no field filter, no audit depth setting, no TLS and no target off
the machine. Nothing leaves the
machine: the exporter sends only to a Unix socket or a loopback address.
