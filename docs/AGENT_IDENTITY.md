# Agent identity

An AI agent's identity is a manifest: a small file naming the agent and
what it may do, signed with the PIV/CAC card of the named operator who
sponsors it. A person answers for every agent, and the agent itself never
holds a key. The kernel registers an agent only when its manifest checks,
records what it does under the agent and its sponsor, and holds it to what
its manifest lists: topics, task targets, data and tools.

## The manifest

`$NGARI_DATA_DIR/sovereign/agents/<agent>.json`, mode 0600, in a directory
of mode 0700. One JSON object:

| Field | Meaning |
|-------|---------|
| `version` | 1, or 2 for a manifest that names models and limits (Models and limits) |
| `agent` | The agent's name: 1 to 64 letters, digits or `.` `_` `-`, starting with a letter or digit; also the file's name |
| `agent_type` | The agent's type, as it registers |
| `permissions` | `tools`, `data`, `publish`, `subscribe` and `tasks_for`, each a list of names: the tools it may call, the data key prefixes it may read and write, the topics it may publish on and subscribe to, the agents it may create tasks for. An empty list allows nothing, and `*` is not taken |
| `not_before`, `not_after` | When the sponsorship holds, UTC; at most 366 days apart, so every agent is reviewed at least once a year |
| `sponsor` | `user`, `name` and `fingerprint`: the named operator and their card's certificate |
| `signed_at`, `nonce` | The card's signing time and 16 random bytes |
| `signature` | The card's signature, hex |

The card signs `ngari-agent-manifest-v1`, a NUL byte, and the manifest's
canonical JSON without `signature` (keys sorted, no spaces, ASCII). Every
field is under the signature, permissions and dates included. The
manifest's SHA-256, as audit entries, requests and grants give it, is the
SHA-256 of that same canonical JSON. The signature is left out of it: an
ECDSA signature can be rewritten into a second form that also verifies,
and that must not give a manifest a second identity. The label is
the manifest's own, so a gate signature or an electronic signature from the
same card can never stand in for one.

## Models and limits

A version 2 manifest is a version 1 manifest with two additions, both under
the card's signature and in the manifest's SHA-256:

| Field | Meaning |
|-------|---------|
| `permissions.models` | A sixth list: the models the agent may use, by the names the signed model manifest lists (`MODEL_SIGNING.md`). A name follows that manifest's rule: 1 to 128 letters, digits or `.` `_` `:` `/` `@` `+` `-`, starting with a letter or digit. A model matches by its exact name; an empty list gives no model, and `*` is not taken |
| `limits` | An object that holds any of the four model limits below for the agent, and may hold `models`: an object giving one or more of the same four limits to a model that `permissions.models` lists. A model's value of a limit is at most the agent's value of that limit where the agent's is set: both hold, so the smaller holds. A model's value over the agent's is refused when a manifest is sponsored and makes a manifest malformed when it is checked; with no agent value the model's stands alone |

| Limit | Unit | Range |
|-------|------|-------|
| `tokens_per_day` | Tokens in one day | 1 to 1000000000000 |
| `requests_per_minute` | Requests in one minute | 1 to 60000 |
| `max_tokens` | Tokens one request may ask for | 1 to 10000000 |
| `concurrent` | Requests in progress at once | 1 to 256 |

`limits` may also hold eight limits on the agent's tasks. They are set for
the agent, never for one model: one under `limits.models` is refused.

| Limit | Unit | Range | Default |
|-------|------|-------|---------|
| `task_steps` | Model requests in one task | 1 to 1000 | 25 |
| `task_tool_calls` | Tools dispatched in one task | 1 to 10000 | 50 |
| `task_tokens` | Prompt and output tokens in one task | 1 to 100000000 | 200000 |
| `task_seconds` | Wall-clock seconds of one task | 1 to 86400 | 900 |
| `tasks_per_day` | Tasks the agent creates in one UTC day | 1 to 1000000 | 1000 |
| `repeat_calls` | Identical calls with identical results in one task | 2 to 100 | 3 |
| `idle_calls` | Calls in a row with no new result in one task | 2 to 1000 | 8 |
| `tool_errors` | Failed or refused calls in a row in one task | 1 to 100 | 3 |

The defaults are the kernel's (`TASK_DEFAULTS`) and are never written into
a manifest. `task_limits(store, agent)` checks the agent's manifest as
`model_grant` does and gives the eight task limits: the manifest's value
of each it sets, and the kernel's default of each it leaves out, so a
signed value is never replaced by a default. A version 1 manifest gets
every default. The kernel's scheduler applies them to every task it runs
through a runaway guard (`RUNAWAY.md`, Tasks the scheduler runs), and the
guard applies the limits it is given in a tool loop an application passes
it to. Each value is the manifest's value, then the kernel's default. The
owner's value in `sovereign/limits.json`, which is to come between them,
is not built: this kernel reads no `sovereign/limits.json`
(`KNOWN_LIMITATIONS.md`).

Each limit is a whole number in its range. A fraction, a number in quotes,
`true`, 0, a negative number and a number out of the range are refused.
`limits` takes only the twelve limits and `models`: any other key is
refused. So are a `limits.models` that is empty, an entry in it that is
empty, and an entry for a model the manifest does not list.
A limit that is left out is not set by the manifest. There is no value for
"no limit" and none for "nothing": an agent is given no model by leaving
the model out.

One version is never read as the other. A version 1 manifest holds exactly
the version 1 fields and the five version 1 lists: with `limits` or a
`models` list added it is malformed, and relabelled as version 2 its
signature does not verify. A version 2 manifest must hold both additions.
Any other version is malformed, so a kernel that reads only version 1
refuses a version 2 manifest.

A version 1 manifest checks by the version 1 rules and holds its agent to
its five lists. It names no model: `model_grant(store, agent, model)`,
which gives what the manifest filed for an agent allows for one model (the
four model limits it sets for the agent and those it sets for that model), refuses it with the reason `no models`,
and refuses a model a version 2 manifest does not list with `model not
listed`. Nothing turns a version 1 manifest into a version 2 one but a new
signature.

Each call of `model_grant` and of `task_limits` reads the manifest again and checks it as
`agents check` does: a suspension, a sponsor without the `sponsor`
role, an expired manifest and a replaced one refuse from the next
call on, with the reasons of the table in When a manifest stops checking.
An error of the operating system while the manifest is checked (a folder
that cannot be listed) refuses with `unreadable`, a sponsor's file that
cannot be read or parsed with its own reason (`bad pinned certificate`,
`bad operator file`, `bad roles file`), and any other error with `error`.
The kernel takes each of these for a check that could not run (When the
check cannot run).
The refusal message is set words and that reason; it names no path and not the
model asked for. What it returns is read for that call alone, so a caller
that changes it changes nothing else. The gateway proxy (`GATEWAY.md`) calls it for each
model request, for the models permission and the four model limits (the
meter holds `tokens_per_day` and `requests_per_minute`, the proxy `max_tokens`
and `concurrent`), and keeps no answer: the service checks the manifest
again for each request and each second of a stream. A gateway that kept the
answer between calls would have a window, from one check to the next, in
which a suspension or a lost role had not reached it yet; this one has none
but the second between the checks of a stream.

A model is matched by its exact name, as the signed model manifest
(`MODEL_SIGNING.md`) lists it: `qwen3` does not match `qwen3:32b`, and
neither does a name in other letter case, with a tag added or with a space.
The gateway proxy gives a model to an agent only
under a name the signed model manifest lists. No `posture` check compares the names a manifest's models
permission holds with the names the signed model manifest lists.

To give an agent models, an operator who may sponsor signs a new manifest
with their card: `agents sponsor AGENT --type TYPE --replace` with every
permission the agent keeps, each `--model`, and the limits. Sponsoring again
states everything again: nothing is carried over from the manifest it
replaces, so without `--model` and without a limit the new manifest is
version 1. The command prints the new manifest's version and models, and
how many models the replaced file says it named (or that it could not be
read; the replaced file is not checked), so
a manifest that drops its models is seen as it is filed. The replaced
manifest is kept under `agents/superseded/` and
does not check when put back. The new manifest has a new SHA-256, so a
grant approved under the earlier one does not hold. An agent that needs no
model needs nothing: its version 1 manifest stays as it is.

This kernel signs, checks and shows the models and limits. It refuses no
call on them and counts nothing (`KNOWN_LIMITATIONS.md`).

## Who can sponsor

A pinned operator with a name (`keys pin-operator`). With a roles file, the
operator must also hold the `sponsor` role (`PIV_CAC.md`); `admin` alone is
not enough, so the people who manage operators and the people who vouch for
agents can be different. The card and PIN are needed for every
sponsorship, whatever `NGARI_OPERATOR_AUTH` says.

## Registration

The kernel registers an agent only when the manifest filed under its name
checks now and names the same agent type. Anything else is refused with
`UnsponsoredAgentError`, which names the reason (`missing`, `expired`,
`check failed`, `wrong type` for another agent type, and the others below)
and never a path. No registry entry is
written; the refusal is recorded as `agent_denied` under `kernel`, with the
resource `register`, the agent's name as the target and the same reason.
The check runs on every registration, so an agent
that registers again after its sponsorship ended is refused and keeps the
state it had. The `agent_registered` audit entry names the sponsor's user id
and the manifest's SHA-256.

`python -m core.kernel` registers the agents built into it that have a
manifest and logs a warning for each that does not.

`NGARI_ALLOW_UNSPONSORED_AGENTS=1` is for an application that has not
sponsored its agents yet. With it, an agent with no manifest filed under
its name is registered and recorded with no sponsor and the reason
`missing`: nothing is under that name and the nearest name above it that
exists is a directory. A name that cannot be a file name is recorded the same
way with the reason `malformed`. A link to nothing on the way, such as a
volume that is not mounted, is not an absence.
An agent that has a manifest is not covered: one that does not check, or
cannot be read, is refused as without the setting, and so is an agent whose
check could not run. The kernel logs a
warning at every start with it on and records it in the `kernel_started`
entry. Only the value `1` turns it on.

### Monitor mode

`NGARI_AGENT_ENFORCEMENT=monitor` is for the time before an application's
agents have complete manifests. With it, a call that enforcement would refuse
is let through and recorded as `agent_would_deny` with the resource `register`,
`act`, `run`, or the manifest list (`publish`, `subscribe`, `tasks_for`,
`data`, `tools`), the call's target as the target, and `reason` as in
`agent_denied` (`not listed`, `unknown agent`, `no agent named`, or the
manifest problem such as `missing` or `expired`). The entry is recorded under
the agent and its sponsor, with no payload.

Monitoring changes nothing else. No request is filed for an operator to
approve. A grant an operator approved is used as in enforcement, and the call
it covers is not recorded as one that would be refused. A suspension is a
person's decision and holds in monitor mode: the agent is refused, and the
refusal is recorded as `agent_denied`, not as `agent_would_deny`. A check that
could not run holds the same way (When the check cannot run). The kernel logs a warning when it is built with the
setting on, records `agent_enforcement` as `monitor` in the `kernel_started`
entry of every start and reports it in `get_status()["kernel"]`. Only the
value `monitor`, in any case, turns it on: another value keeps enforcement and
is warned about.

Two limits. Agents already in the registry are not checked again until they
register. A runtime built outside the kernel (`AgentRuntime(...)`) has no
store to check against and registers any agent.

## Attribution

`create_task(..., by=AGENT_ID)` and `publish_event(..., by=AGENT_ID)` name
the agent that acts. The audit entry is then recorded under `agent:<name>`
with its sponsor's user id and the manifest's SHA-256, checked at that
moment. The state changes of a task are recorded under the agent the task
belongs to in the same way. A call that names no agent is recorded under
`kernel`. A subscriber's callback runs as a call of its own: what it does
is recorded under the agent it names, never under the agent whose message
it received.

An id that is not registered is refused with `UnknownAgentError`. An agent
whose manifest does not check may not act: the call is refused with
`UnsponsoredAgentError`, which names the reason, and the refusal is recorded
as `agent_denied` under the agent with the resource `act` and the reason
`not sponsored`, `suspended`, `paused` or `check failed`, so taking the
sponsor role away, retiring the sponsor's card or letting the manifest expire
stops the agent at its next call. A task that is already queued does not run
(Permissions); its state changes are recorded with no sponsor and the reason.

The kernel records the agent its caller names. It does not authenticate the
agent: code in the application's process can name any registered agent.
Keeping agents apart from each other is the application's.

## Permissions

Each public method of the kernel needs something from its caller:

| Method | Needs | Checked against |
|--------|-------|-----------------|
| `register_agent` | `sponsor` | A manifest for that name and type that checks |
| `create_task` | `tasks_for` | The name of the agent the task is for |
| `publish_event` | `publish` | The topic |
| `subscribe_event` | `subscribe` | The topic |
| `read_events` | `subscribe` | The topic |
| `store_data` | `data` | The key, by prefix |
| `read_data` | `data` | The key, by prefix |
| `delete_data` | `data` | The key, by prefix |
| `permit_tool` | `tools` | The tool's name |
| `start` | `host` | Nothing: whoever runs the process |
| `tick` | `host` | Nothing |
| `stop` | `host` | Nothing |
| `get_status` | `host` | Nothing |
| `inference_manager` | `host` | Nothing: whoever runs the process builds the manager |

The agent named with `by=` must have the target in that list of its
manifest. Names match exactly, with no `*`; an agent that creates tasks for
itself lists its own name. `data` is the one list of prefixes: a key is
covered when it starts with one of them, so `reports.` covers `reports.q3`
and not `reports`. A key holds no `/`, so a prefix with one covers nothing. Anything else is refused with
`PermissionDeniedError` before anything is written, and the refusal is
recorded as an `agent_denied` audit entry under the agent, with the list,
the target and the reason (`not listed`, `unknown agent`, `not sponsored`,
`check failed`).
A call that is not listed can be approved once by an operator (Requests and
grants).

A call that names no agent is refused the same way (`no agent named`,
recorded under `kernel`), whether it comes through the kernel's methods or
through the runtime or the data plane the kernel built
(`kernel.agent_runtime`, `kernel.data_plane`). A renewed manifest takes
effect at the next call.

The kernel does not run tools. An application's tool dispatcher calls
`permit_tool(tool, by=AGENT_ID)` before it runs one: a tool the manifest
lists is let through and recorded as `tool_permitted`, anything else is
refused and recorded. Stored data is recorded under the agent as well.

A subscription is held to its agent at every message. The callback gets a
message only while the agent that subscribed is registered, may act, and
has the topic under `subscribe` in its manifest; a suspension, a lapsed
sponsorship or a renewed manifest takes effect at the next message. The
first message held back is recorded as `agent_denied`, and no further one
until a message gets through again. A subscription lasts, so an approval
of one call does not make one: `subscribe_event` needs the topic in the
manifest, and an approved `subscribe` request lets one `read_events` call
through.

A task that is queued does not run once the agent it belongs to may not act: its handler is not called, the task ends in
`error`, and the refusal is recorded with the list `run`.

With `NGARI_ALLOW_UNSPONSORED_AGENTS=1`, a call that names no agent and an
agent with no manifest are let through. An agent that has a manifest is
still held to it, and when that manifest stops checking (it expired, its
sponsor lost the role or the card) the agent may not act: the setting
never gives an agent more than its manifest did. Removing the manifest
file is what makes it an unsponsored agent again.

Limits. A tool is checked only when the dispatcher asks: one that never
calls `permit_tool` is not held to the manifest. The caller names the agent
(Attribution), so this holds an agent to its manifest inside an application
that passes ids truthfully; it does not contain the application itself.

## Delegation

A task one agent creates for another runs with only what both hold. The
task records, as `delegated_by`, the ids of the agents it was created under:
those whose delegated task the creating call ran in, oldest first, then the
agent that created it. A task no agent created, which enforcement refuses and
monitor mode allows, has none.

While the scheduler runs the task's handler, every call the agent that acts
makes is also held to each agent in that list, against that agent's current
manifest: a topic, a data prefix, a tool, or an agent to task that any of them
does not list is refused, and recorded as `agent_denied` with the reason
`not held by delegator`. A task made inside a delegated task carries the whole
chain, so the permissions only narrow down it. The other reasons are
`delegator not sponsored` (its manifest does not check),
`delegator suspended`, `delegator paused` (Pause), `delegator unknown` (no
such agent is registered) and `check failed` (a delegator's check could not
run). An agent that acts with
no manifest, as monitor mode and `NGARI_ALLOW_UNSPONSORED_AGENTS=1` allow, is
held to its delegators as well, and so is a call inside the handler that
names no agent.
A delegator that has no manifest and is allowed to have none holds what it
would act with, which is everything. No request is filed for operator
approval: it would widen the agent, not the delegators. In monitor mode the
refusal is recorded as `agent_would_deny` and let through, except a
suspended or a paused delegator and a delegator whose check could not run,
which hold.

The narrowing applies while the scheduler runs the handler, that is to code
the application runs through `process_queue`. A handler the application calls
itself is not scoped. A task is a file in the agents directory, and anyone who
can write there can change who a task is for and who delegated it
(`KNOWN_LIMITATIONS.md`).

## Commands

All run as `python -m core.kernel agents <command>` (or `ns-bos agents ...`)
and take `--data-dir`.

| Command | Does |
|---------|------|
| `agents sponsor AGENT --type TYPE` | Signs a manifest for AGENT with the operator's card and files it. `--tool`, `--data`, `--publish`, `--subscribe` and `--task-for` each add one permission and repeat; `--days` sets how long it holds (default 90, at most 366), in the digits 0 to 9 with no sign, space, underscore or leading zero. `--model` adds one model and repeats; `--tokens-per-day`, `--requests-per-minute`, `--max-tokens`, `--concurrent`, `--task-steps`, `--task-tool-calls`, `--task-tokens`, `--task-seconds`, `--tasks-per-day`, `--repeat-calls`, `--idle-calls` and `--tool-errors` each set one limit for the agent, and `--model-limit MODEL LIMIT N` sets one limit for one listed model and repeats. Each limit is written in the digits 0 to 9, from 1, with no sign, space, underscore or leading zero. With a model or a limit the manifest is version 2; with neither it is version 1 (Models and limits). Before the PIN is asked for, the manifest is sized as if signed by the longest sponsor (a 64-character user id, a printed name of 128 characters that JSON writes in 12 bytes each, a fingerprint) with the longest signature a pinned certificate with an accepted key can give (278 hex digits for P-521, as many as the modulus for RSA); one that could be over 65536 bytes, the most the kernel reads, is refused with no card asked, and recorded as `agent_sponsor_refused` with the reason `too large`. The signed manifest is sized again and checked as the kernel will check it before it is filed: one over 65536 bytes is not filed (`too large`), and one that does not check is not filed (its reason); both are recorded as `agent_sponsor_refused`. A manifest filed under the name by someone else while the card signed is kept and the new one is not filed (`exists`); an error of the operating system before the new manifest is in place under the agent's name leaves the earlier state as it was, with no new file and, with `--replace`, the earlier manifest still filed and its copy under `agents/superseded/` taken away again and synced, so it is not counted replaced (`error`). If that copy cannot be taken away, the command says the earlier manifest may refuse as `superseded` and to run `agents check AGENT` and, if it does not check, `agents sponsor AGENT --replace`; both are recorded as `agent_sponsor_refused` with the card's fingerprint. Once the new manifest is in place it is filed: if the agents directory cannot be synced to disk afterwards, `agent_sponsored` is recorded and the command exits 3 (not 1, so a script does not take it for a refusal and sponsor again without `--replace`), saying the directory could not be synced; if the `agent_sponsored` entry cannot be written either, it also exits 3 and says both. The output gives the version and the models, and with `--replace` how many models the replaced file says it named. An existing manifest is renewed only with `--replace`, and the one it replaces is kept under `agents/superseded/`. Two replacements of one manifest at once take turns, so each keeps the one it replaces. The request is checked before the PIN is asked for; the new manifest is checked as the kernel will check it before it is filed. |
| `agents list` | Each filed manifest, and each name that has only a suspension or a pause record, and whether it checks now; exits 1 if any does not. A line that does not check reads `AGENT: NOT SPONSORED (reason): message`, and for a paused agent `AGENT: PAUSED: message`; `agents check` prints a paused agent as `check: NOT SPONSORED (paused): message` on standard error. |
| `agents requests`, `agents approve ID`, `agents deny ID` | Lists refused calls that wait for a decision, and lets one through once or turns it down (Requests and grants). `--hours` of `agents approve` is written in the digits 0 to 9 with no sign, space, underscore or leading zero. A `--days` or `--hours` that is not written so is refused by the argument parser with exit 2; one that is written so and is out of range exits 1 (`--days must be 1 to 366`, `--hours must be 1 to 168`). |
| `agents suspend AGENT`, `agents resume AGENT` | Stops an agent at once, and lets it run again (Suspension). |
| `agents trips`, `agents release TRIP --resume [--extend LIMIT N]` or `--end` | Lists the agents a runaway trip paused and the tasks held with no trip id, exiting 1 while any is open; resumes or ends the held task with the operator's card, which lifts the pause (Pause, and `RUNAWAY.md`). |
| `agents end-held TASK` | Ends a task held with no trip id with the operator's card, as `agents trips` lists it. The task is ended and never resumed; the first 8 characters of its id are typed before the PIN (`RUNAWAY.md`, Ending a hold with no trip). |
| `gateway keys mint`, `list`, `renew`, `revoke` | Run as `python -m core.kernel gateway keys ...`: mints, lists, renews and revokes the keys an agent presents to the local AI gateway (Gateway keys). |
| `gateway usage` | Run as `python -m core.kernel gateway usage`: prints each agent's tokens and requests for the day and whether the audit log agrees with the file; reads files only and needs no key (`GATEWAY.md`, Budgets and rate limits). |
| `agents check AGENT` | Checks AGENT's manifest now and prints its sponsor, expiry, permissions, models and limits; exits 1 if it does not check. |

## When a manifest stops checking

A manifest checks only while its sponsorship holds, so taking any part away
takes the agent's sponsorship away with it. `agents list` and `agents check`
give the reason:

| Reason | Cause |
|--------|-------|
| `missing`, `unreadable`, `malformed` | No manifest, one that cannot be read, or one without the shape above. JSON that gives a key twice in one object, or holds `NaN` or `Infinity`, is malformed |
| `wrong agent` | A manifest filed under another agent's name |
| `not pinned` | The sponsor's certificate is not pinned, for example moved to `operators/retired/` |
| `not the sponsor` | The operator files do not give that certificate to that user and name |
| `weak key` | The certificate's key is one the kernel does not accept |
| `expired`, `not yet valid` | The manifest, or the sponsor's certificate, is outside its dates |
| `signature` | Any field changed after signing |
| `no sponsor role` | The sponsor does not hold the `sponsor` role |
| `superseded` | The manifest was replaced with `agents sponsor --replace` and put back, or was signed before one the running kernel already accepted |
| `suspended` | A person suspended the agent (Suspension) |
| `paused` | A runaway trip paused the agent, until a person releases it (Pause) |
| `error` | Given by `model_grant` and `task_limits` only: an error other than one of the operating system while the manifest is checked (`unreadable` is given for that). The error's type, with no message and no path, is logged at warning level |

## When the check cannot run

The check of an agent reads its manifest, its suspension record, the pinned
certificates, the operator files, the roles file and the kept copies of
replaced manifests. The check could not run when one of these cannot be
read or looked at, or is not what it must be: a read the operating system
refuses (`EACCES`, `EIO`, `ELOOP`), a file where a directory belongs, a link
to nothing on the way (a volume that is not mounted), an operator, roles or
certificate file that cannot be parsed, or any other error in the check,
such as a value that cannot be parsed or a record that is not the shape the
code expects. Only a name that is plainly not there, below a directory that
exists, is an absence. The action is refused, in every mode:

| Path | Refused with | Recorded as `agent_denied` with resource |
|------|--------------|------------------------------------------|
| `register_agent` | `UnsponsoredAgentError` | `register`, under `kernel` |
| A call with `by=` (`create_task`, `publish_event`, `subscribe_event`, `read_events`, `store_data`, `read_data`, `delete_data`, `permit_tool`) | `UnsponsoredAgentError` | `act`, under the agent |
| A queued task | Not run; the task ends in `error` | `run`, under the agent |
| A delegator of the task whose handler runs | `PermissionDeniedError` | the manifest list, under the agent that acts, or `kernel` for a call that names no agent |
| A message to a subscriber | Held back | `subscribe`, under the subscriber, once it is written |
| A grant looked for when a call is not listed | `PermissionDeniedError` | the manifest list, under the agent |

The reason is `check failed`, which `agents list` and `agents check` give as
the reader's own reason (`unreadable`, `bad operator file`, `bad roles file`,
`bad pinned certificate`). The entry and the raised error hold no path and
no error text, and the kernel logs the reader's reason or the error's type
alone. The scheduler goes on to the next task. Monitor mode does not let the
action through: a check that could not run says nothing about what the
manifest allows, so there is nothing to record as a call that would be
refused. `NGARI_ALLOW_UNSPONSORED_AGENTS=1` does not cover it either: the
setting is for agents with no manifest, and an agent whose check could not
run may have one.

This refuses every agent the damaged file concerns. Whoever can change the
permissions under `sovereign/`, put a file or a link where
`agents/suspended/` belongs, or write an operator file, a pinned certificate
or the roles file the code cannot parse, stops every agent: each refusal is
recorded as `check failed`, told apart from a person's suspension, until the
file is put right. A file that changes while it is checked can give one
`check failed` that the next call does not: the refusal holds for that call.

Refusals are recorded without filling the disk. A refused registration, an
agent that may not act, an unknown id and a call that names no agent are
each recorded the first time, then not again for an hour while the same
refusal is the last recorded for that name. A minute's budget for names no
registered agent has is kept apart from each registered agent's own, and the
others are counted in one entry a minute, at each tick and at the stop
(`AUDIT_LOG.md`). Each such call is refused all the same. A task that fails
holds a kernel refusal's own words, or the error's type for any other error. `agents list`
lists nothing from a folder it cannot look at; the check of each agent
refuses it on its own.

A restart does not change this. The kernel checks an agent when it acts, not
when it starts, so a kernel that starts while the check cannot run records
its start and refuses the agent at its first call. `python -m core.kernel`
starts, logs each of its agents as not registered with the reason, and
records each refusal.

A pinned certificate, an operator file or the roles file that is a FIFO
makes the check wait rather than fail (`KNOWN_LIMITATIONS.md`).

## Requests and grants

A call the kernel refuses because its target is not in the agent's manifest
is filed as a request under `agents/requests/`: the agent, the list, the
target, the manifest's SHA-256 and the time. It holds no payload. The
`agent_denied` entry names the request.

    python -m core.kernel agents requests
    python -m core.kernel agents approve ID [--hours N] [--pin-file FILE] [--final-try-ok]
    python -m core.kernel agents deny ID [--pin-file FILE] [--final-try-ok]

`agents requests` lists what waits and the grants not yet used. `agents
approve` and `agents deny` take the card and PIN of an operator who, with a
roles file, holds `sponsor`.

An approval is a grant for exactly that agent, list and target under that
manifest. It lets one call through, within 24 hours unless `--hours` says
otherwise (1 to 168). The kernel does nothing on the agent's behalf: the
agent makes the call again, the grant is used up and moved to
`agents/grants/used/`, and the call is recorded as `agent_grant_used` with
the operator who approved it. The call after that is refused again. A
used grant that is put back where grants wait lets nothing through: the
kernel also asks its audit log, whose entries are keyed, whether the grant
was used.

A grant does not hold when it has expired, when its signature or any field
does not check, when the operator who approved does not hold the
sponsor role or is not pinned, or when the agent's manifest was
renewed. A suspended agent cannot use one. A grant that does not hold when
the call is made is moved to `agents/grants/void/` and kept, and the call,
refused, is filed as a request again. A renewed manifest has a new SHA-256, so
the call is asked for under a new request id and the grant of the earlier
manifest is never looked at: it stays where grants wait and lets nothing
through. `agents requests` lists the grants that are not used and still within
their hours, that one among them.

A denial is kept under `agents/requests/denied/`, and the same request is
not filed again under that manifest. A call an agent repeats files one
request, and one agent has at most 16 waiting, so a looping agent cannot
fill the disk with them. Calls that name no agent, name an agent that is
not registered, or come from an agent that may not act file nothing.

## Suspension

    python -m core.kernel agents suspend AGENT [--reason TEXT] [--pin-file FILE]
    python -m core.kernel agents resume AGENT [--pin-file FILE] [--final-try-ok]

`agents suspend` stops an agent at once. Any named operator can do it with
their card and PIN, whatever roles are set: stopping an agent needs no
permission beyond being a known person. From the kernel's next call the
agent is not registered, may not act, and its queued tasks do not run,
whatever its manifest says. This holds with
`NGARI_ALLOW_UNSPONSORED_AGENTS=1` as well, and for an agent that has no
manifest.

A model request made in a task of the agent through a manager from
`NSBOSKernel.inference_manager()` is refused before any engine is asked, with
`PermissionDeniedError` and the reason `suspended`, which names `agents
resume` and not `agents release`. It is asked at entry, before each request
to an engine and before each request and round of a tool loop, so a loop
already running stops at its next round, none of that round's tools run and
nothing is sent to the engine for it. A request in a task that a suspended
agent delegated is refused with the reason `delegator suspended`. A
suspension that cannot be read refuses as a check that could not run. A call
with `by` for a suspended agent is told to use `agents resume`, not `agents
sponsor`.

The suspension is a file, `agents/suspended/<agent>.json`, mode 0600,
holding who suspended the agent, when, the reason given (up to 256
characters) and the card's signature over those. Any file under that name
suspends the agent, readable or not, so damaging the record never lifts
it. Only a name that is plainly not there is no suspension. When whether an
agent is suspended cannot be told, because `agents/suspended/` cannot be
searched, is a file or is a link to nothing, the agent is refused as a check
that could not run (When the check cannot run).

`agents resume` lifts a suspension. With a roles file the operator must hold
`sponsor`. `agents suspend` sends the PIN without reading the card's tries
first, so that an emergency stop is not held back; `agents resume`, `agents
release`, `agents approve`, `agents deny` and `gateway keys mint` read them
first and refuse a blocked card, and a card on its last tries unless
`--final-try-ok` is given (`PIV_CAC.md`, Checks on a card before its PIN);
`agents end-held` reads them too, and `agents sponsor` sends the PIN without
reading them. The
record is moved to `agents/suspended/lifted/` and kept. A resumed agent is
held to its manifest as before; a manifest that stopped checking in the
meantime still does not check.

An agent that only exists with unsponsored agents allowed, under a name
that cannot be a file name, cannot be suspended.

## Pause

A runaway trip in a task of a registered agent pauses the agent
(`RUNAWAY.md`, The pause and the release). The pause is a file,
`agents/paused/<agent>.json`, mode 0600 in a directory of mode 0700, which
the kernel files before it records the trip. It is read as a suspension
record is: any file under that name pauses the agent, readable or not, and
only a name that is plainly not there is no pause; one that cannot be
looked at refuses as a check that could not run. A suspension is checked
first. While paused the agent is refused with the reason `paused` in every
mode, monitor mode and `NGARI_ALLOW_UNSPONSORED_AGENTS=1` included: it is
not registered, may not act, its model requests through the kernel's
manager are refused before any engine is asked, and its queued tasks are
not run and stay `pending`, where a suspended agent's end in `error`. A
delegator that is paused refuses what is asked under it (`delegator
paused`). Other agents run on.

`agents release TRIP` lifts the pause with an operator's card: `--resume`
needs the `sponsor` role, as `agents resume` does, and `--end` any named
operator, as `agents suspend` does. The release is filed as
`agents/paused/released/<trip>.json` and the pause record is removed. Like a
suspension, the pause rests on a file: removing it by hand lifts the
pause, and `posture` then fails `runaway_trips` for a trip with no pause
record and no release entry.

## Gateway keys

    python -m core.kernel gateway keys mint AGENT --uid UID --out FILE [--hours N] [--renew-days N] [--pin-file FILE] [--final-try-ok]
    python -m core.kernel gateway keys list
    python -m core.kernel gateway keys renew --key-file FILE
    python -m core.kernel gateway keys revoke KEYID

A gateway key is what a sponsored agent presents to the local AI gateway.
This release has the keys, these commands and the function that checks a
presented key (`GatewayKeys.check_key` in
`core/kernel/data_plane/gateway_keys.py`). The gateway service reads these
keys (`GATEWAY.md`); the kernel starts it only when `NGARI_GATEWAY` is `1`,
and an agent is still named by its caller everywhere else (Attribution).

A key is the text `ngk_<id>_<secret>`. The id is 16 random bytes in hex and
the secret is 32 random bytes in URL-safe base64, both from the kernel's
random source, which is the approved generator in FIPS mode (`FIPS.md`).
`gateway keys mint` writes the key once, to the new file `--out` names,
mode 0600, and prints the id and never the key. The store keeps the
SHA-256 of the secret in `sovereign/gateway/keys.json`, mode 0600, and
never the secret.
The secret, and its SHA-256, go to no log line, error or audit entry.

A key is bound to one agent, to the SHA-256 of the manifest that agent had
when the key was minted, and to up to 16 user ids (`--uid`, repeated). It
lasts 24 hours unless `--hours` says otherwise, and 168 at most, and never
longer than the agent's manifest.

Minting needs the card of an operator who holds the `sponsor` role when
roles are set, the same check as `agents sponsor`. The agent's manifest
must check when the command starts, ahead of the PIN, and again after the
card signed. The key is drawn ahead of the card, and the card signs
the key's id and the SHA-256 of its secret with the agent, manifest, user
ids and lifetime. The mint entry keeps that signature, its time and nonce,
and the SHA-256 of the bytes the card signed, so while the record is on
file the signature can be checked against it. `check_key` does not check
it: a keyed mint entry is enough (`KNOWN_LIMITATIONS.md`).

The key file belongs to the operator who ran `gateway keys mint`. The
operator hands it to the agent's user, for example
`install -o AGENTUSER -m 0600 FILE DEST` run as root, and removes FILE.
The key works only from the user ids it names, and `gateway keys renew`
must be run as one of them.

`gateway keys revoke KEYID` needs no card and no key: whoever can write the
data directory can take access away, and can do so when the card or the
master key is not at hand. It revokes the key and every key that renewed
it, as `keys.json` or any log entry names them, and writes a
`gateway_key_revoked` entry for each of them the log does not hold yet,
also when the file calls them revoked already. An id that is in no
record is revoked all the same: its entry is written, so a record put
under that id later does not count.

`gateway keys renew --key-file FILE` replaces the key in FILE with a
successor and retires the old key, with no card, for 30 days (`--renew-days`,
0 to 90) from the minting. After that a new key needs the card. The key
must name the user id that runs the command. A successor
has the same agent, manifest, user ids and `renew_until`, and lasts as many
hours as the key it renews. A retired key that is presented again revokes
every key that came after it, once the log holds the
`gateway_key_renewed` entry a renewal writes after it moves the successor
into FILE: one of the two holders is not the agent. A run stopped between
the move and that entry leaves it out, and the next `gateway keys renew`
of FILE writes it first. The
successor is written to `FILE.next`, then its record to `keys.json`, where
it counts for nothing yet, then its mint entry, then the old key is
retired in the file, and then the successor is moved over FILE. A run that
is stopped ahead of the mint entry leaves the old key working in FILE.
One stopped after it leaves the old key retired, and a successor in
`FILE.next` that the next run moves into place; until then the retired key
is refused and presenting it revokes nothing. The next run decides by
the record and the secret alone: the successor's record is on file and
active, its mint entry is in the log, it renews the key in FILE, and the
secret in `FILE.next` is its own. It retires the old key in `keys.json`
when the file still calls it active. A suspended agent does not stop that,
a revoked successor is removed and not put in place, and a store or log
that cannot be read leaves `FILE.next` where it is.
`renew` refuses a key file whose name ends in `.next`: it names the key file of
the agent, and a waiting successor is put in place by running it on that file.

`keys.json` is not trusted alone. A record counts only when the audit log
holds its `gateway_key_minted` entry, with a MAC that checks under the
store's audit key, naming the record's id and the SHA-256 of its fields.
A record that was added or changed by hand has no such entry. A
`gateway_key_revoked` entry, with or without a MAC, revokes a key whatever
the file says, and so every key that came after it. A keyed
`gateway_key_minted` entry that renews a key retires that key and names
its successor whatever the file says. A mint entry without a MAC retires
nothing, and a `gateway_key_renewed` entry retires nothing on its own: a
renewal entry without a MAC counts for nothing.
A revoked or retired state that only the file holds is a revocation: the
first read of the store with the audit key writes its
`gateway_key_revoked` entry, reason `file`, so that putting the file back
does not bring the key back; a read without the audit key writes nothing.
The commands that mint, renew and list therefore read the master key;
`revoke` does not. Whoever runs `gateway keys renew` can read the audit key,
and with it can write a mint entry for any agent with no card
(`KNOWN_LIMITATIONS.md`).

The audit log's size is taken under its shared lock, and the log is read
up to that size without the lock, so an append never waits for a reader.
A log that ends ahead of that size changed while it was read: it is read
again, on from where the last good read stopped when the log is larger and
its last line is where it was, and whole otherwise, and when that happens
twice no key is let through (`log unreadable`). A read that fails keeps nothing of what it checked.
Each entry is checked as `audit verify` checks it: its hash, its link to
the entry ahead of it, and its MAC under the audit key. Entries are taken
by the action they parse to, however it is spelled, and a chained entry
must be written as the data plane writes it: its fields in order, dumped
with the default separators and ASCII escapes. An entry taken out of the
middle, one changed in place in what it says or in how it is spelled, or
a line that is no entry, refuses every key (`log broken`). A tail that a
write cut short is not read; the next append sets it aside. Cutting
entries off the end of the log keeps the chain whole: that is in
`KNOWN_LIMITATIONS.md`. A log larger than 1 GiB, a line longer than
1 MiB, or a lock held for 5 seconds lets no key through either
(`log unreadable`).

`check_key(presented, now, uid=UID)` gives the key's id, agent, manifest
SHA-256 and user ids, or refuses with one of these reasons, in this order.
The caller's user id is a keyword it must give, an int; `now` is a
`datetime` with a time zone, or the time now when it is not given. The
record is found by the id, and the secret's SHA-256 is compared in
constant time, also for an id no record has.

| Reason | Cause |
|--------|-------|
| `malformed` | The text is not `ngk_`, 32 hex digits, `_` and 43 base64 characters |
| `clock` | The time given is not a `datetime` with a time zone, or, once the key is found, is earlier than its minting |
| `store unreadable` | `keys.json` is there and cannot be read, is not a regular file, or holds a record that is not well formed. Every key is refused |
| `log unreadable` | The audit log is there and cannot be read, is not a regular file, is too large, has a line too long, or its lock is held too long. Every key is refused |
| `log broken` | The audit log's chain does not hold. Every key is refused |
| `bad key` | No record has that id, or the secret is not the record's |
| `not recorded` | The audit log holds no keyed mint entry for the record as it stands |
| `revoked` | The key, or a key it came after, was revoked, in the file or in the log |
| `retired` | The key was renewed. Presenting it revokes its successors |
| `expired` | The key's `not_after` has come |
| `wrong uid` | The caller's user id is not an int the key names |
| `suspended` | The agent is suspended. The key is kept and works again when the agent is resumed |
| `paused` | A runaway trip paused the agent (Pause). The key is kept and works again when a person releases the trip |
| `not sponsored` | The agent's manifest does not check now |
| `superseded` | The agent has another manifest than the one the key was minted under |
| `not renewable` | At a renewal only: the key's `renew_until` has come |

A file that is not a key store stops every key. The next command that
changes the store moves it to `keys.json.corrupt-<time>` and starts an
empty one, so the keys it held stay refused. A record is dropped from the
file 30 days after the later of its `not_after` and `renew_until`.
`keys.json`, the audit log and a key file are opened without waiting and
must be regular files: a pipe under one of those names is refused at once.

`gateway keys list` prints each record's id, agent, state, user ids and
dates; exits 1 when the store cannot be read.

## Audit entries

`agents sponsor` records `agent_sponsored`, with the sponsor as the actor,
the agent's name as the resource, and the manifest's SHA-256, type, expiry,
certificate fingerprint and whether it replaced one; a refusal by the card or
the role check, a request too large to file (`too large`, before the PIN and
again after the card signs), a signed manifest that does not check, another manifest
filed under the name while the card signed (`exists`) and an error while
filing (`error`) record `agent_sponsor_refused` with its reason
(`AUDIT_LOG.md`). `agents
suspend` and `agents resume` record `agent_suspended` and `agent_resumed`,
with the operator as the actor and the SHA-256 of the suspension record,
and their refusals as `agent_suspend_refused` and `agent_resume_refused`.
The reason an operator gives for a suspension stays in the record and is
not put in the log. `agents approve` and `agents deny` record
`agent_request_approved` and `agent_request_denied`, and a refusal of
either as `agent_approval_refused`. None of these carries a MAC, as the
commands never read the master key; the manifest, the suspension record
and the grant carry the card's own signature.

`gateway keys mint` records `gateway_key_minted`, with the operator as the
actor, and a refusal by the card as `gateway_key_mint_refused`. A renewal
records `gateway_key_minted` for the successor and `gateway_key_renewed`
for the key it retires, both under `agent:<name>`. A revocation records
`gateway_key_revoked` with the reason `operator`, `reuse`, `file` or `run`, and a key
refused at a renewal records `gateway_refused`. The fields are in
`AUDIT_LOG.md`, Gateway key entries.
