# Local AI gateway

The gateway is the one endpoint on this machine through which an agent run by
its launcher reaches an inference engine. It is HTTP on a Unix socket,
a check of each request's gateway key, `GET /v1/models`, and a proxy for
`POST /v1/chat/completions` and `POST /v1/completions` to one engine on this
machine (The proxy, below). A service built with no proxy answers every
other request 501. `python -m core.kernel` builds and starts it when
`NGARI_GATEWAY` is `1`. An application that holds the `Gateway` starts a run of
agent code through `Gateway.launcher.run`, and that run has a connection to the
gateway (Starting the gateway, below); the kernel's own start runs no agent
code. The gateway is off unless asked for. `GatewayService` in
`core/kernel/gateway/service.py` and `Proxy` in `core/kernel/gateway/proxy.py`
are what the kernel builds.

## What it is and what it is not

It is a local HTTP service on a Unix socket in the kernel's data directory.
A caller must be a process of an allowed user id and must present a gateway
key (`AGENT_IDENTITY.md`, Gateway keys) that the key store accepts for that
user id. The other caller is a sandboxed run that `Gateway.launcher.run`
starts: it has a connection of its own and a key of its own (Starting the
gateway). The service
lists the models a caller's agent may use. It records what it grants and,
folded, what it refuses.

It is not a network boundary, and it is not a way to stop a process from
reaching an engine by another route. An engine listens on a loopback port,
and any process on the machine can connect to that port and skip the
gateway. Until engines are confined by the operating system, the gateway
governs the callers that go through it and no others. The service opens no
TCP or UDP socket.

It does not name an agent beyond its key: the key says which agent it was
minted for and the service believes it. A key is a bearer secret, and whoever
holds the file can use it from a user id the key names.

The proxy is the only code of the gateway that reaches an engine, and it
reaches one engine at one loopback address that the code that builds it
gives. An agent cannot name an engine, an address or a path of an engine
in a request.

## Trust model

- The service runs in the kernel's process, under the kernel's user. Code in
  that process, code under that user and root can read the keys, the
  policy and the audit key without the service.
- The peer's user id comes from the operating system (`SO_PEERCRED`). A peer
  with no credentials is refused.
- The key store is not trusted alone: a key counts only with its mint entry
  in the keyed audit log (`AGENT_IDENTITY.md`, Gateway keys).
- The agent's signed manifest is checked for each key check and again for a
  listing: a suspension, a sponsor who lost the role, an expired manifest
  and a replaced one stop the next request.
- A model is listed only when the agent's manifest names it and the signed
  model manifest vouches for it (`MODEL_SIGNING.md`). The listing asks no
  engine, so it cannot say that the weights an engine would load are the
  ones the manifest names; that check belongs to the request that uses a
  model, which the proxy makes with what the engine reports
  (`KNOWN_LIMITATIONS.md`).
- A model request is served only with signing configured. The listing
  follows the inference manager and lists every granted model when signing
  is off; the proxy refuses every model then.

## The socket and who may connect

The service listens on
`$NGARI_DATA_DIR/sovereign/run/gateway/gateway.sock`. The directory
`run/gateway/` is made with the mode below, and the socket's mode is set on
the bound name without following a link and checked before the service
listens.

| Access | Directory | Socket |
|--------|-----------|--------|
| Owner (default) | 0700 | 0600 |
| Group (`NGARI_GATEWAY_GROUP` names a group) | 0710, in that group | 0660, in that group |

`NGARI_GATEWAY_GROUP` is a group name or a number. The kernel's user must be
able to give files to that group. A group that does not exist stops the start.
The service gives the directory its mode and group only when it makes the
directory. A `run/gateway/` that is there already must be the kernel user's
with the mode and group the access asks for, and is never changed: one that
differs stops the start (`directory mode`), so changing between owner and
group access means removing the directory. `sovereign/` and `sovereign/run/`
must be owned by the kernel's user and, in owner mode, closed to the group and
others (no reading, writing or searching); with a group they must not be
writable by the group or others. The service opens and checks them and does
not change their modes. A client in the group reaches the socket only when the
operator gives the group search permission on those two directories. The API
service refuses a `run/` directory open to the group, so group access and the
API service do not run together on one data directory.

A uid may connect only when `sovereign/api_policy.json` (`API_SERVICE.md`)
lists it with the group `gateway`. With no policy file nobody may connect,
the kernel's own user included. The group holds no API method: a uid with
only `gateway` can reach no API call. The policy is read when the service is
built.

A socket left by a service that was killed is removed when it is a socket
of the kernel's user and a connection to it is refused. A socket where a
connection is not refused, and anything else under the name, stops the start.

| Reason the service does not start | What does not check |
|-----------------------------------|---------------------|
| `group unknown` | `NGARI_GATEWAY_GROUP` names no group |
| `directory in the sandbox` | The data directory is under a directory the sandbox binds read-only |
| `directory unusable` | A directory cannot be opened or made |
| `directory owner` | A directory is another user's |
| `directory mode` | `sovereign/` or `sovereign/run/` is open to the group or others (with a group, to writers), or `run/gateway/` has not the mode or group the access asks for |
| `socket path taken` | Something that is not a socket of the kernel's user holds the name |
| `socket in use` | A connection to the socket there is not refused |
| `socket unusable` | The socket cannot be bound or its mode set |
| `socket mode` | The bound socket has not the mode or group above |
| `not recorded` | The start entry cannot be written |

The policy file's own reasons (`API_SERVICE.md`, Turning it on) stop the start too.

## Requests

A connection carries one request and one reply, and the reply ends the
connection (`Connection: close`). The head is read first and the key is
checked before any body is read. Bytes after the request are not read: a
pipelined request is not served.

The parser takes `METHOD SP target SP HTTP/1.1` and header lines in plain
ASCII. It refuses with 400 a bare CR or LF, a control character, a line that
begins with a space or tab, a space before a colon, a header named twice, a
request with no `Host`, any version but HTTP/1.1, a target that does not
begin with `/` or holds a space or `#`, a `Transfer-Encoding` header (chunked
request bodies are not read), and a `Content-Length` that is not 1 to 10
digits. `Expect: 100-continue` is answered with `100 Continue` once the key has
passed, when the body is not empty and no byte of it came with the head; any
other `Expect` is refused. The path is the target before a `?`,
as sent: it is not decoded or normalised.

| Limit | Value |
|-------|-------|
| Head of a request (request line and headers) | 16384 bytes |
| Headers | 64 |
| Target | 2048 bytes |
| One header value | 4096 bytes |
| Body | 4194304 bytes |
| Time to send the head | 3 seconds |
| Time to send the body | 30 seconds |
| Time to take a reply | 10 seconds |
| Connections served at once | 16 |
| Connections a user id other than the kernel's holds at once | 4 |
| Places kept for a user id that holds no connection | 2 |
| Window of the refusal entries | 60 seconds |
| Refusals held in a window | 256 |

The time to send the head runs from the moment the connection's thread starts
reading, not from the connect, and is not extended by bytes that arrive
slowly. It is short because no key has been checked yet:
any user id with the group `gateway` can open a connection and send nothing.
The body time runs from the end of the head, and only a request whose key
passed gets it. A connection that passed the key check can last the head
time, plus the body time, plus the time the handler takes, plus the time to
take a reply.

A connection over the limit of 16, over the 4 one user id other than the
kernel's own may hold, or into
the last 2 places while its user id holds one already, gets a 503 and no
thread, and the places a connection held are given back whatever ends it.
The cap of 4 is by user id and does not apply to the kernel's own user id,
which stays bound by the total of 16, the 2 kept places and the deadlines. In
owner mode (the default) only the kernel's user and root can reach the
socket, and every agent runs as the kernel's user, so all agents share one
user id: one agent, with a key or with none, can occupy every place but the 2
kept, and the cap protects only other user ids (those of a group, or root).

| Status | When |
|--------|------|
| 200 | A listing |
| 400 | A request that is not the form above, or a body the peer did not finish |
| 401 | Any refusal of the user id or the key, and a listing for an agent whose manifest does not check now |
| 408 | The head or the body is late |
| 413 | A body over the limit, for a caller whose key passed |
| 431 | A head over the limit |
| 500 | The handler failed or gave no response |
| 501 | A request that is not a listing, with no proxy installed |
| 503 | Too many connections (`busy`), a listing that cannot be recorded, or a connection turned away while the service is stopped for the audit log (`audit failed`, with `Retry-After`) |

The proxy adds the statuses of its table of replies (The proxy, Replies and
errors).

Every error status has a fixed body, `{"error":{"message":"...","type":"gateway_error"}}`,
with fixed words and nothing from the request. Every refusal of the user id
or the key is the same 401, bytes and status, so a caller cannot tell an
unknown key from a revoked one by the reply. The other statuses (400, 408,
413, 431, 500, 501 and the 503 of `busy` and of `audit failed`) are not the 401. A peer whose user
id is not in the policy is answered before its request is read, so it can
tell that case from a refused key by how soon the 401 comes.

## The key

The key is the `ngk_<id>_<secret>` of `gateway keys mint`, sent as
`Authorization: Bearer KEY`. `gateway keys mint` reads the card's tries before
it sends the PIN, and refuses a blocked card and a card on its last tries
unless `--final-try-ok` is given (`PIV_CAC.md`, Checks on a card before its
PIN). The service asks the key store (`check_key`) for
the peer's user id. The store finds the record by the id, compares the SHA-256 of the
secret with `hmac.compare_digest`, and refuses a key with no mint entry in the
keyed log, a revoked, retired or expired key, a user id the key does not name,
and a key whose agent is suspended, does not check or has another manifest
(`superseded`). A retired key that is presented again revokes the keys that
came after it when its renewal is recorded in the audit log; with no such
entry it is refused as `retired` and revokes nothing. An error the check does
not name refuses.

## GET /v1/models

The reply lists the models that the agent's manifest names under
`permissions.models` and that the signed model manifest lists, sorted by
name, in the OpenAI list form:

    {"object":"list","data":[{"id":"qwen3:32b","object":"model","created":0,"owned_by":"local"}]}

A version 1 manifest names no model, so its list is empty. With model
signing off (no signing key pinned and `NGARI_REQUIRE_SIGNED_MODELS` unset)
every model the manifest names is listed, as the inference manager lets every
model through. With signing on, a model the manifest names and the signed
manifest does not list is left out, and so is every model when the key is
gone or the manifest does not check. The query string is ignored.

Each granted listing is recorded before the reply is sent; a listing that
cannot be recorded is answered 503.

## Every other request

A request with a good key that is not `GET /v1/models` goes to the handler:
`handler(request, body, caller)` returns a `Response` (`gateway/http.py`), or
a `Stream`, which is sent in chunks as it is made (The proxy, Streams). The
default handler returns the 501 with the fixed body, whatever the method and
path, and a service built with no proxy answers every such request so.
`Proxy` takes the place of the default handler of a service that has not
started (`set_handler`); a handler cannot be changed on a running service.
`caller` holds the key's id, the agent, the manifest's SHA-256, the peer's
user id and process id, and `link`, which says whether the peer has closed its
connection. A handler that raises or returns anything else gets a 500.

## Refusal reasons

Each reason below is written in a `gateway_refused` entry and never in a
reply: the reply is the 401, the status of the table above or, for the
proxy's reasons, the status of its table of replies.

| Reason | Meaning |
|--------|---------|
| `no credentials` | The operating system gave no peer credentials |
| `uid not allowed` | The uid does not hold the group `gateway` in the policy |
| `no key` | No `Authorization` header |
| `bad key` | Not the Bearer scheme, no token, or a token no record matches |
| `malformed` | A request the parser refuses, a body cut short, or a token that is not a key |
| `too large` | A head or a body over the limit |
| `timeout` | The head or the body was late |
| `busy` | A connection over the limits above |
| `audit failed` | The service is stopped because an audit entry could not be written (When the audit log cannot be written) |
| `no place` | The proxy: the agent has its places with the engine taken, or all 8 are |
| `rate` | The proxy: the agent's `requests_per_minute` (or the model's) is used up in the window |
| `budget` | The proxy: the request's worst case would take the day over the `tokens_per_day` of the agent or of the model |
| `over budget` | The proxy: the request reserves more tokens than the whole `tokens_per_day` of the agent or of the model |
| `name` | The proxy: the agent's or the model's name is one the audit log would mask |
| `meter failed` | The proxy: the meter's file cannot be written |
| `check failed` | The key check raised an error it does not name |
| `not sponsored` | The agent's manifest does not check now |
| `superseded` | The agent has another manifest than the key's |
| `not recorded` | The key's mint entry is not in the keyed log |
| `revoked` | The key was revoked |
| `retired` | The key was renewed and its successor is in place |
| `expired` | The key's time is over |
| `wrong uid` | The key does not name the peer's uid |
| `suspended` | The agent is suspended |
| `paused` | A runaway trip paused the agent |
| `store unreadable` | The key store cannot be read |
| `log unreadable` | The audit log cannot be read for the check |
| `log broken` | The audit log's chain does not hold |
| `clock` | The time is before the key's minting |
| `not found` | The proxy: a path that is not a route as sent |
| `bad method` | The proxy: a route with another method |
| `invalid request` | The proxy: a body that is not in the form, or not `application/json` |
| `model not listed` | The proxy: the model is not in the agent's grant |
| `model refused` | The proxy: the signed model manifest or the engine's report does not vouch for the model |
| `signing off` | The proxy: no signing key is pinned and signing is not required |
| `tool not listed` | The proxy: a declared tool is not in the manifest |
| `engine owner` | The proxy: a socket at the engine's port has an owner that is not allowed, or the tables cannot be read |
| `engine not accepted` | The proxy: a connection to the engine was not listed as accepted within half a second (the engine is busy, or nothing accepts it) |
| `engine down` | The proxy: nothing listens at the engine's port |
| `engine list failed` | The proxy: the engine's model list (Ollama) did not come within 5 seconds, came with another status, was over 4194304 bytes or not in the form |

## Audit entries

`gateway_started`, `gateway_stopped`, `gateway_models_listed`,
`gateway_refused` and `gateway_audit_failed` (`AUDIT_LOG.md`, Gateway service entries); the proxy adds
`gateway_request`, `gateway_call`, `gateway_tool_removed` and
`gateway_meter_rebuilt` (The proxy, Budgets and rate limits). Refusals are
folded: for each uid, reason and key, one entry in each 60-second window with
a count and the times of the first and the last refusal, written by a thread
of its own when the window closes, and at the stop. An entry is written up to
a minute after its refusal, so it can come after the entry of a grant that
followed it: the times in `first` and `last` say when. Counts held when the
process is killed are lost. A refusal that names no key is held under its
reason alone once 256 are held in a window; one that names a key is always
held under it. The refusals counted while the service is stopped for the
audit log are written right after its `gateway_audit_failed` entry.
`gateway_stopped` is the last entry: the refusals not yet
written come before it, and a connection still running after the stop writes
none. A request with a bad key is recorded without the key. Nothing of a prompt, a reply, a key or
a header goes to the audit log or the log.

## When the audit log cannot be written

The first entry the service fails to write stops it, whatever the entry and
whatever the error: a start entry, a call's end entry, a tool removal, a
listing or a window of refusals. An entry the stop itself writes does not
count. The service writes no retry of the entry, so that an append that
failed at its sync cannot be written twice.

While the service is stopped:

- Every new connection from a uid the policy allows is answered 503
  `unavailable` before a thread is made, with `Retry-After` set to the
  seconds to the next probe (at least 1, at most 60). No key is checked, no
  meter file is written and no entry is appended. The refusal is counted
  under the reason `audit failed`, by uid. A uid the policy does not allow
  still gets the 401. A run's connection (`serve_connection`) is turned away
  the same way.
- A connection admitted just before the stop is refused at its start entry:
  `gateway_request` and `gateway_models_listed` are not written while the
  service is stopped, the request is refused as `not recorded` (a 503
  `unavailable` without `Retry-After`) and its reservation is given back. The
  check and the stop are made under the kernel's call lock, so no start entry
  falls between the failure and the entry that records it.
- Calls already under way run to their end. Their `gateway_tool_removed` and
  `gateway_call` entries are tried as before; one that fails is counted and
  the request id of a `gateway_call` is kept. A whole reply whose end entry
  fails is not given, and a stream ends with the `unavailable` event.
- No window of refusals is written or tried.

The thread that writes the refusals probes the log with one entry,
`gateway_audit_failed`: 5 seconds after the stop, and after each probe that
fails at twice the interval before it, up to 60 seconds (10, 20, 40, 60, 60).
A stop that begins within 60 seconds of a resume starts at twice the interval
the last stop ended with, so a fault the probe does not meet does not become a
stop and a resume every 5 seconds. When the entry is written the service takes
requests again and writes the refusals it held, in the same hold of the
kernel's call lock, so no request's start entry falls between the two. The
entry's details are `first` and `last` (the times of the first and of the last
entry that failed, probes left out), `entries` (entries that failed while
stopped), `calls` (how many of them were `gateway_call`), `ids` (the request
ids of those calls, oldest first, at most 32), `refused_ids` (the request ids
of `gateway_request` entries that failed, oldest first, at most 32) and
`probes` (probes that failed before it). It holds no payload, key, model name,
error text or path. A request in `refused_ids` never reached the engine: its
start entry failed, so the request was refused, and the entry can still be in
the log when the failure was in the sync. A call in `ids` did reach the engine
and its end entry is missing; an id in `ids` whose `gateway_call` is in the
log too is an entry whose bytes reached the file while its sync failed. A
failed probe that fails with an OSError is a failed append, so the data
plane's `audit_appends_failed` count includes it; failures of another kind are
not counted there.

The service logs an ERROR line, "an audit entry is not written", for every
entry it fails to write other than a probe, and one more ERROR line at the
stop, which names the error's type and nothing else. It logs one WARNING line
when it takes requests again. A failed probe logs nothing.

To restore service, fix the cause (space on the log's file system, the log's
owner or mode, the key store) and wait at most 60 seconds for the warning
line, then read `audit show --action gateway_audit_failed`. A restart is not
a way around the stop: the kernel does not start on a log it cannot write.
The one fault a restart is the only fix for is a key store replaced under a
running kernel: every append then fails until the kernel restarts. At the
service's stop while stopped, `gateway_audit_failed` is written first, then
the refusals, then `gateway_stopped`, each tried; when the log still refuses
entries at that stop, none of them is written and the record of the stop is
lost. The state is in memory: a kernel killed during a stop leaves no entry
for it. A value the data plane refuses before it touches the log (an
action, actor or resource that is not a non-empty string, details that are
not a dict or that JSON cannot hold) refuses that one request and does not
stop the service when the entry is the one that begins a request or a
listing, and the refusal is counted as `not recorded`. Any other entry
refused for its value stops the service as any other failed entry does, with
a call's request id kept; a window of refusals refused for its value is
counted among the lost entries, and the windows after it are still written.
The meter's own file is
a separate case: a request whose reservation cannot be written is refused
(`meter failed`) and the next request tries again; it does not stop the
service.

## The proxy

`Proxy(service, engine)` (`core/kernel/gateway/proxy.py`) is the handler of
a service that has not started. It serves two routes and refuses everything
else before it reaches an engine. `core/kernel/gateway/wire.py` holds the
form of a request and of a reply and does no input or output of its own.

| Route | Served by |
|-------|-----------|
| `GET /v1/models` | The service (above) |
| `POST /v1/chat/completions` | The proxy |
| `POST /v1/completions` | The proxy |

Ollama, llama.cpp's server and vLLM answer these two paths in the same
OpenAI form, so one proxy serves them all. `python -m core.kernel` builds it
for Ollama only, with no registered model files (Starting the gateway);
llama.cpp's server and vLLM are served by a `Proxy` an application builds with
`model_files`. No other path of an engine is a
route: not `/api/pull`, `/api/delete`, `/api/create`, `/api/show`,
`/api/chat` (Ollama's own form), `/completion`, `/props`, `/slots`,
`/tokenize` or any path under `/v1` other than the three above. A request
for one is a 404 and nothing is sent to the engine.

### The path

A path is a route only as sent. It is not decoded, collapsed or case-folded,
so `/v1//chat/completions`, `/v1/chat/completions/`, `//v1/chat/completions`,
`/V1/chat/completions`, `/v1/chat%2fcompletions`, `/v1/%63hat/completions`,
`/v1/./chat/completions` and `/v1/x/../chat/completions` are 404, whatever
the engine would make of them. A target with a query, even an empty one
(`?`), is a 404 on a route that takes none. A route with another method is
a 405: `GET` on a `POST` route, and every method but `GET` on `/v1/models`.

### The order of the checks

A request is served only when each of these holds, in this order, and
nothing is sent to the engine before step 10, and then only on a connection
whose far end has been checked.

1. The path is a route and the method is its method.
2. The key is checked again as at the head of the request (The key): the
   mint entry, the state, the dates, the user id and the agent's manifest,
   suspension and pause. The body can take 30 seconds to arrive, and the
   key of the head says nothing about the moment the body is whole. A key
   that fails gets the same 401 as every other.
3. The manifest checks now and is the one the key was minted for.
4. The body is `application/json`, alone or with `charset=utf-8` or
   `charset=utf8`, in any letter case (415 otherwise: another parameter, or no
   `Content-Type`), strict JSON, and holds no field the route does not take.
5. The model is in the agent's grant: the manifest is version 2 and
   `permissions.models` holds the name exactly (403 `model not permitted`).
6. The rest of the body is in the form below.
7. Every tool the request declares is in `permissions.tools` (403 `tool not
   permitted`), and the model is in the signed model manifest (403 `model
   not verified`). With no signing key pinned and
   `NGARI_REQUIRE_SIGNED_MODELS` unset, signing is off and every model is
   refused: the proxy has no pass-all.
8. Every socket that listens at the engine's port is owned by an allowed
   user (the early refusal of The engine).
9. The agent is within its rate limit and its budget: the request's
   reservation still fits (Budgets and rate limits). A request over either is
   a 429 (`rate limit exceeded` or `token budget exceeded`) and holds nothing;
   one that reserves more than the whole budget is a 400 (`request too large
   for budget`), and a name the audit log would mask a 403 (`name not
   permitted`).
10. The agent and the proxy have a place free (Places), and on a connection
   whose engine-side socket is owned by an allowed user the engine reports
   the model's digest and size as the signed manifest has them (The model); a
   model list that does not come, or is not in the form, is a 502 `engine
   unavailable`.
11. The request's reservation is held against the budget and written to
   disk, and the start of the request is in the audit log. A request that
   cannot be recorded is a 503, its reservation is given back, and nothing
   is sent.

### The request

The body is strict JSON: an object, with no key twice, no `NaN` or
`Infinity`, and valid UTF-8. A field that is not in the lists below is
refused (400 `unsupported field`), not dropped. The body sent to the engine
is built again from the fields taken, in one fixed form, so no field the
gateway does not know reaches an engine, and `user` is not sent.

| Route | Fields |
|-------|--------|
| Chat | `model`, `messages`, `stream`, `stream_options`, `max_tokens`, `max_completion_tokens`, `temperature`, `top_p`, `seed`, `stop`, `presence_penalty`, `frequency_penalty`, `n`, `tools`, `tool_choice`, `parallel_tool_calls`, `response_format`, `user` |
| Completion | `model`, `prompt`, `stream`, `stream_options`, `max_tokens`, `temperature`, `top_p`, `seed`, `stop`, `presence_penalty`, `frequency_penalty`, `n`, `user` |

- `model` is a name the signed model manifest could list.
- `messages` has 1 to 256 messages. A message has a `role` (`system`,
  `developer`, `user`, `assistant` or `tool`) and `content` that is text or a
  list of at most 64 text parts. A message may have a `name` of 1 to 64
  letters, digits, `_`, `.`, `:` or `-`. An assistant message may have
  `tool_calls` (at most 16, each `id`, `type` `function` and `function` with
  `name` and `arguments` as text), and only with them may it have no content.
  A `tool` message has a `tool_call_id`.
  A part that is not text, such as an image, is refused.
- `prompt` is text.
- `stream` is true or false. `stream_options` is `{"include_usage": true}`
  or `{"include_usage": false}` and only with `stream`. A stream asks the engine for its
  usage; the caller gets it only when it asked.
- `max_tokens` and `max_completion_tokens` are whole numbers from 1 and are
  one limit: the engine is sent `max_tokens`, and a request that sends both
  must send the same number in each (400 `invalid field` otherwise). The most
  a request may ask for is the smaller of the manifest's `max_tokens` limit
  for the agent and for the model, or 4096 when it sets none. A request that
  asks for more is a 400 (`max_tokens over limit`). A request that asks for
  none is sent the most.
- `n` is 1. `temperature` is from 0 to 2, `top_p` from 0 to 1, the two
  penalties from -2 to 2, `seed` a 64-bit whole number, `stop` text or at most
  4 texts.
- `tools` has at most 64 declared tools, each a function with a name of 1 to 64
  letters, digits, `_`, `.`, `:` or `-`, a description and parameters that
  `inference/schema_check.py` takes (a schema it takes is the only one a call
  can be checked against); a description is at most 4096 characters.
  `tool_choice` is `none`, `auto`, `required` or a declared tool, and it and
  `parallel_tool_calls` are taken only with `tools`. `response_format` is
  `text` or `json_object`.

A 400 for the form of the body has one of six fixed bodies: `invalid json`,
`unsupported field`, `invalid field`, `max_tokens over limit`, `too many
messages` and `too many tools`. A reply never names the field, the value or
the text that was wrong. The other 400s are `bad request`, for a request whose
head or body the HTTP reader refuses (Requests), and `request too large for
budget` (Budgets and rate limits).

### The model

A model is served when the manifest grants it and the signed model manifest
lists it with the digest and size the kernel can learn for it. A name matches
exactly: `qwen3` is not `qwen3:32b`.

- Ollama: the proxy asks the engine's model list (`GET /api/tags`, within 5
  seconds) and compares the digest and size of the model, under the name
  with `:latest` added when it has no tag, with the signed ones. No digest in
  the list, or no model, refuses (403 `model not verified`). A list that does
  not come, comes with another status, is over 4194304 bytes or is not in the
  form is a 502 `engine unavailable` (`engine list failed`): nothing is
  reserved and no prompt is sent. A list the engine does not accept within
  half a second, or whose owner is not allowed, is a 502 `engine unavailable`
  as well.
- llama.cpp and vLLM report no digest. The model needs a file registered for
  it (`model_files` of the proxy), and the proxy hashes that file. A model with
  no file is refused. A file that is read when it is settled is hashed once,
  and one request at a time reads a file: the first request for a model of many
  gigabytes waits for that read, on its own thread and holding its place with
  the engine, with no look at its peer, and a request for the same file made
  meanwhile waits for it and then uses the hash kept.

It is what the engine reports or what a file holds, not the weights the
engine loads (`KNOWN_LIMITATIONS.md`).

### The engine

`inference.RelayEngine(kind, host, port)` is the one engine of a proxy. The
kind is Ollama, llama.cpp or vLLM and the host is the literal `127.0.0.1` or
`::1`: a name, another address or a host other than loopback is a
`ValueError` at build, whatever `NGARI_AIR_GAP` says. Building it contacts
nothing. The engine's address is the kernel's configuration; no request
names it.

The allowed users are those of `NGARI_ENGINE_UID`, a list separated by
commas, or, when it is unset, the kernel's own user and root. A value that is
not a list of user ids stops the build (`engine uid`). The owner of the engine
is checked twice.

First, before a connection is made, the proxy reads `/proc/net/tcp` and `tcp6`
and requires every socket that listens where a connection to the engine would
go (the engine's address or the unspecified address, on its port) to be owned
by an allowed user. This is the early refusal: a socket of another user is a
502 `engine unavailable` and the refusal `engine owner`, and no listener is
the refusal `engine down`. It reads the user id of a listening socket, which
is that of the process that made it.

Second, on every connection the proxy makes to the engine (the model list,
a chat request, a completion), the proxy makes the connection itself, finds
the engine's end of it in the tables of `/proc/net` (the socket whose
address is the engine's and whose remote address is the proxy's own port),
and sends no byte until that socket is owned by an allowed user. Only a
socket a process has accepted counts, and the user id the table gives is that
of the process that accepted it. A connection the engine has not accepted yet
is listed with the inode 0 and the user id of the process that made the
listening socket, which says nothing of who will accept it, so it is waited
for: a connection that is not listed, or not accepted, within half a second
is refused as `not accepted`, which a busy engine can be told by from an
owner that is not allowed. A table that cannot be read and an owner that is not
allowed are refused as `owner`, and a socket connected to itself is no engine.
The user checked is the one the table gives at the time of the accept: an
engine that accepts as one user and hands the connection to a process of
another is checked as the first. The connection is closed with nothing sent, the request is a 502
`engine failed` with the reason `owner` or `not accepted` in its entry (a model list that is
refused so is a 502 `engine unavailable` before the start of the request is
recorded), and the refusal `engine owner` or `engine not accepted` is counted. A user who binds an
engine's port while the engine is down or restarting is sent no prompt, and
not the model list.

A process of an allowed user can still be sent a request: any process of the
kernel's own user or of root by default, or of a user `NGARI_ENGINE_UID`
names, that listens at the engine's port is taken for the engine. A listening
socket one user made and another user accepts on (a socket made by a service
manager for an engine that runs as its own user) is checked as its acceptor:
the user that runs the engine is the one to name.

| Limit | Value |
|-------|-------|
| Time to connect | 5 seconds |
| Time for a connection to be listed and accepted, for its owner to be read | half a second |
| The model list, from the call to the end of its body | 5 seconds, 4194304 bytes |
| The engine's reply head to a request that streams, to its first byte, from the end of the check of the owner | up to 420 seconds (120 and 300 together), or the time the request has left |
| The engine's reply head to a request that does not stream | the time the request has left |
| The first piece of a stream's body after a head that came before it | 300 seconds, or the time the request has left |
| Longest silence between two later pieces of a reply | 60 seconds |
| Time one request may last, from the start of its exchange with the engine | derived from its output tokens: 600 to 3600 seconds (below) |
| Time to write to the client | 10 seconds |
| Time for the client to send its head and its body | 3 and 30 seconds (the service) |
| A reply that does not stream | 8388608 bytes |
| A stream | 33554432 bytes, a line of at most 262144 |

The time one request may last starts when its exchange with the engine is
built, which is before the connection is made. It is the output tokens the
request may ask for (what it asked for, or the most the manifest allows)
over the lowest speed the engine is taken to keep, with 120 seconds added for
loading a model and evaluating the prompt, and no less than 600 and no more
than 3600 seconds:

    total = min(3600, max(600, max_tokens / rate + 120))

The rate is 2 tokens a second, or the number in
`NGARI_GATEWAY_MIN_TOKENS_PER_SECOND`, from 0.1 to 100, read when the proxy is
built; it is ASCII digits with an optional fraction (no sign, no exponent, no
other digits or spaces inside), and any other value stops the build (`min
rate`). The
default 4096 tokens at 2 tokens a second is 2168 seconds, so an engine that
keeps 5 tokens a second finishes with a wide margin and one that keeps 2
finishes. The floor, 600 seconds, holds up to 960 tokens at that rate, and
6960 tokens and more are the ceiling, 3600.
A request that outlasts its total is cut: a stream ends after the text it
has sent with an `engine timeout` event, and a request that does not stream is a
504, and its work is lost. The service puts no time of its own on a request
past its body: no limit on the handler and none on the connection holds it
shorter than its total.

No redirect is followed: a redirect is a status the proxy does not relay. The
engine is asked for no compression, and no environment proxy and no
credential file (`.netrc`) is used for the loopback call. The reply head is
read within one deadline whatever way the engine spreads its bytes, and each
read of the reply within the limits above. An engine sends the head of a reply
that does not stream when it has finished it, so such a request waits for the
head as long as the request may last. Engines differ in when the head of a
stream comes. vLLM is expected to send its head at once and to spend the time
loading and evaluating the prompt before the first piece, which the first-piece
wait of 300 seconds covers. Ollama is expected to send its head with its first
piece, after the model has loaded and the prompt has been evaluated, so for it
the wait for the head covers that time. The proxy waits for either: the head of
a stream is waited for as long as the head time and the first-piece time
together, 420 seconds, and at most as long as the request may last. No real engine
was run for this; the engines are tested against fakes of their wire. After a
head that came earlier the first piece has the first-piece time, and the pieces
after it the silence limit. A reply is
relayed only when its status is 200 and its type is `application/json`
(`text/event-stream` for a stream). The size of a chunk of the engine's reply
is read as the standard has it, 1 to 16 hexadecimal digits, an extension after
a semicolon (spaces and tabs may come before it), and a carriage return and a
line feed; any other form (a sign, a space after the digits and no extension,
`0x`, an underscore, a bare line feed) is a reply that closed.

While the engine has not sent its head, the request waits on a thread of its
own and the request's connection looks at the peer, the deadline and the key
every quarter second. A request given up on in that wait ends on its own
connection at once and the connection to the engine is shut down. The
engine's thread, and the place with the engine it holds, end when the step it
is in ends: at once once it waits for the head, after the connection (at most
5 seconds) or the check of its owner (at most half a second) before that.

### The reply

A reply that does not stream is read whole, checked and built again from the
fields the gateway knows: `id`, `object`, `created`, `model`,
`system_fingerprint`, one choice with its `message` (`content`, `refusal`,
the tool calls that pass) or `text`, its `finish_reason`, and `usage`.
Anything else the engine sent is not forwarded. A reply that is not in this
form, in a choice other than the first or with a finish reason that is not
lower-case words, is a 502 `engine failed`.

### Streams

A stream is sent as `text/event-stream` in chunks, one event of the form
`data: {...}` and a blank line for each piece, as soon as the proxy has read it.
At most one read of the engine's socket (64 KiB) and the tool calls being held
are buffered. Each event is built again from the fields the gateway knows.
Content, reasoning and refusal text pass at once. The stream ends with
`data: [DONE]`.

The engine's stream must end with `[DONE]` after a choice that finished. These
end the stream with one error event and the end of the body, and none of the
engine's bytes after them are forwarded:

| Event | Message |
|-------|---------|
| Bad JSON, a field the form does not take, a field other than `data`, a line over the limit, a line that is not UTF-8, a chunk of a second choice, a call whose name changes, a stream over its limit, a stream that ends with no `[DONE]` or with `[DONE]` before the finish | `engine failed` |
| A deadline: the engine is silent too long, or the request is over its time | `engine timeout` |
| The key or the manifest does not check any more | `refused` |
| The audit log cannot take the entry that ends the request | `unavailable` |

An error event is `data: {"error":{"message":"...","type":"gateway_error"}}`.
When the end of the request cannot be recorded, the last event is the
`unavailable` one in place of `[DONE]` or of another error event, and the
body is not ended in order: the connection is closed with no last chunk, so a
client does not take the end of a stream for the end of a recorded request.
Otherwise a client that reads the body to its end finds the chunked body
ended in order after it. A stream whose engine fails before it sends its head is a
reply with a status, not a stream (Replies and errors).

The usage chunk (`choices` empty) goes to the caller only when it asked
for it. The token counts in the audit entry are the engine's report, whether
or not the caller asked.

### Tool calls

The gateway enforces the tools in a reply, which an agent's own dispatcher may
then run. A tool call reaches the caller only when all of these hold:

- the request declared the tool and the manifest lists it;
- its arguments fit the declared parameters, by the check of
  `inference/schema_check.py` (types, `required`, `enum`, bounds,
  `additionalProperties`, a key twice refused);
- the reply has at most 16 calls.

A call that does not is removed from the reply and written to the audit log
as `gateway_tool_removed`, with the tool's name when it is 1 to 128 letters, digits or
`.`, `_`, `:`, `/`, `@`, `+`, `-` and starts with a letter or digit, and `-`
otherwise, and the reason: `not declared`, `not listed`,
`arguments` (with the schema check's reason word) or `too many`. The calls
that pass go on. When the choice ends in `tool_calls` and none is left, it
ends in `stop`.

In a stream the deltas of a tool call are held, whatever way the engine splits
them (the whole call in one delta as Ollama sends it, or a name and then
pieces of the arguments as llama.cpp and vLLM do), until the choice finishes.
Each call that passes is then sent as one delta with its name and its
arguments as a checked, compact JSON text, and the finish chunk follows. No
part of a call that is removed is sent. At most 32 calls are held and their
arguments at most 262144 bytes; more ends the stream with `engine failed`.
Arguments are given in the checked form: text the engine gave with spaces or
another key order reaches the caller as compact JSON.

The proxy does not read the text of a reply. It does not detect a prompt
injection and it is no guardrail.

### While a request is under way

The key and the manifest are checked again each second of a stream and of
a wait for a reply, and once more before a whole reply is given. A key that
does not check any more (revoked, retired, expired), a suspension, a pause and a
manifest that was replaced end the request: a stream with a `refused` event,
a request that has not a reply with the 401 (the same bytes as every 401). The
engine's connection is shut down in both cases. A runaway trip that pauses
the agent ends its streams the same way.

A client that closes its connection ends the engine's request: the proxy
looks at the connection every quarter second, shuts the engine's connection
down and writes `client gone`. A client that shuts only its sending side
after its request looks closed too. A client that does not take what is
written within 10 seconds is gone.

### Places

The proxy holds at most 2 requests with the engine for one agent, and 8 in
all. The manifest's `concurrent` limit for the agent replaces the 2 for that
agent (the smaller of it and the model's, when the manifest sets both), and
never gives it more than the 8. A manifest that sets `concurrent` for a model
only gives the agent the smaller of that and the 2: raising the cap above 2 is
the agent's own limit. A request over a limit is a 429 `too many requests` and
the refusal `no place` (a connection over the gateway's own limit is a 503 and
`busy`). The gateway serves 16 connections, so a place with the engine is
never more than half of them: `GET /v1/models` and a refusal are served while
every engine place is taken. A place is held from its admission, after the
checks of the engine's port, the rate and the budget, to the end of the
request, a stream included, and is given back whatever ends it. A request
holds its place for as long as it lasts, up to its total of 3600 seconds, so a
few slow requests fill the places: with 2 for one agent, the third request of
that agent is a 429 at once, whatever the engine is doing, and a place is free
only when one of the two ends.

A request that holds places because the engine has hung lasts up to its total:
3600 seconds at the most, 2168 by default and 600 for a small request. An
operator can see a request in flight as a `gateway_request` entry with no
matching `gateway_call`. Suspending or pausing the agent, or revoking its key,
cuts the request within about a second, because the key and the manifest are
checked again every second, during the wait for the head too, and stopping the
engine ends it. Places are counted per agent and not per key, so 4 agents (or one
manifest with `concurrent` set to 8) fill the 8 places with the engine; in owner
mode every agent has the kernel's user id, so a user id tells them apart no
better.

### Replies and errors

Every reply of the proxy that is not the engine's rebuilt reply has a fixed
body, `{"error":{"message":"...","type":"gateway_error"}}`, with words from
this table and nothing from the request, an engine or an exception.

| Status | Message | When |
|--------|---------|------|
| 400 | `invalid json`, `unsupported field`, `invalid field`, `max_tokens over limit`, `too many messages`, `too many tools` | The body |
| 400 | `request too large for budget` | The request reserves more than the whole `tokens_per_day` of the agent or of the model |
| 403 | `name not permitted` | The agent's or the model's name is one the audit log would mask |
| 401 | `unauthorized` | The key or the manifest does not check now |
| 403 | `model not permitted` | The model is not in the grant, or the manifest is version 1 |
| 403 | `model not verified` | The model is not in the signed manifest, the engine's report or file does not match it, Ollama's model list lacks the model, or signing is off |
| 403 | `tool not permitted` | A declared tool is not in the manifest |
| 404 | `not found` | A path that is not a route as sent |
| 405 | `method not allowed` | A route with another method |
| 413 | `request too large` | A body over 4194304 bytes (the service) |
| 415 | `unsupported media type` | The body is not `application/json` |
| 429 | `too many requests` | No place with the engine |
| 429 | `rate limit exceeded` | The agent, or the agent and the model, has had its `requests_per_minute` in the window |
| 429 | `token budget exceeded` | The request's reservation would take the day over a `tokens_per_day` |
| 502 | `engine unavailable` | No listener, or an owner not allowed, at the engine's port, a connection for the model list that the engine does not accept within half a second, or no model list in the form from the engine |
| 502 | `engine failed` | The connection failed, or the engine answered with another status or type, closed early or sent a reply that is not in the form |
| 503 | `unavailable` | The request or its end cannot be recorded, the meter's file cannot be written, or the service is stopped for the audit log (with `Retry-After`) |
| 504 | `engine timeout` | A deadline of the engine |

### Audit entries

The proxy writes through the kernel's keyed audit method, as the agent, with
the sponsor and the manifest (`AUDIT_LOG.md`, Gateway proxy entries).
`gateway_request` is written before the engine receives the request, and
before the first byte of a reply is relayed. `gateway_call` is written once
the request ends, and before the last piece of a stream (`[DONE]` or an
error) is sent for a stream and before a whole reply is given. A whole reply
whose `gateway_call` cannot be written is not given, and the service stops until the
audit log takes an entry (When the audit log cannot be written). `gateway_tool_removed`
is written for each call removed. `gateway_request` carries what the request
reserved and `gateway_call` what it was charged (Budgets and rate limits),
each with the epoch, sequence number and state of the meter's file after the
change. `gateway_meter_rebuilt` is written when a `Proxy` is built over a file
the audit log does not vouch for; a proxy that cannot write it is not built.

Refusals before the engine are the folded `gateway_refused` entries, with
the reasons of Refusal reasons, above. No entry holds a prompt, a reply, a tool call's arguments, a
header, a key or text from an engine.

### Engines

The proxy is built against what the three engines send on these paths. It is
tested here against fake engines, real servers on loopback ports written for
the tests, and no real engine was run: this machine has no engine and no
GPU.

| Engine | Tested against |
|--------|----------------|
| Ollama | A fake of its OpenAI-compatible paths: the chunked server-sent events with `data:` lines and `data: [DONE]`, a whole tool call in one delta, `usage` in a last chunk with empty `choices`, the model list at `/api/tags` |
| llama.cpp's server | A fake that speaks as Ollama's does and splits a tool call over deltas with `content` null and the usage in the finish chunk; the model is checked by a registered file |
| vLLM | The same fake and the same registered file as llama.cpp |

Ollama's own `/api/chat` form (NDJSON) is not served. An engine that differs
from these fakes in a way that matters is refused as `engine failed` and
nothing of its reply is relayed.

### What the proxy does not do

- It counts what the engine reports. The tokens charged are the engine's
  counts, no less than the floor of the bytes and no more than the
  reservation (Budgets and rate limits); an engine that reports too little is
  charged the floor, which is a bound and not a count, and the meter does not
  cap what an engine uses.
- It holds an agent to the limits of its manifest and to no other: the
  owner's file of default limits is not built, and there is no limit on a key's
  requests; the 8 places are the whole gateway's limit on requests to the
  engine, and a user id other than the kernel's holds at most 4 connections
  (Requests).
- It does not stop a process from calling the engine directly. A process that
  reaches the engine's loopback port skips the gateway until the operating
  system confines the engines.
- It does not run tools and does not check text.
- It has no engine routing: one proxy has one engine.

## Budgets and rate limits

The proxy counts what each agent sends, in tokens and in requests, and holds
the agent to the two limits a version 2 manifest can give it, for the agent
and for each model it names: `tokens_per_day` and `requests_per_minute`
(`AGENT_IDENTITY.md`). The other two model limits are held by the proxy as
before: `max_tokens` (The request) and `concurrent` (Places). `Meter` in
`core/kernel/gateway/meter.py` does the counting; a `Proxy` builds one for its
service's store unless it is given one, and is not built when the meter's
file or the audit log cannot be used (`meter`).

A manifest that sets no `tokens_per_day` gives the agent no budget, and one
that sets no `requests_per_minute` gives it no rate limit: that agent is
counted and never refused for the limit it has not got. Where the agent and
the model both set a limit, both hold. No default budget exists: the owner's
file of default limits is not built.

### What is counted

For each agent, for one UTC day: the tokens and the requests, and the same
for each model the agent used. A request counts once, when its reservation is
made. Tokens are the prompt and the output together. The counts are the
agent's and not the key's: two keys of one agent share them. The day's counts
are kept in `sovereign/gateway/usage.json` (The file).

### Reserve, then settle

Before the engine is asked anything, the proxy reserves tokens for the
request against the day's budget: the output tokens it may ask for
(`max_tokens` as sent), one token for each byte of the body sent to the engine
(the most a byte-level tokenizer can make of it: digit runs are a token a
digit on some), and a fixed allowance of 512 tokens for the request and 32 for
each message. The allowance covers the chat template an engine applies and a
system prompt it holds, which are not in the body.

    reserved = max_tokens + bytes sent + 512 + 32 * messages

Under one lock the meter looks at the rate, then at the budget, adds the
reservation to the day's counts, writes the file and only then lets the
request go on. A reservation that would take the day's tokens over the
budget (an exact fit passes) is refused: requests that ask together are
admitted only while their reservations fit. A request that reserves more than
the whole budget, of the agent or of the model, can never be served; it is
refused with its own words and no time to wait (`over budget`), before the rate
and the remaining budget are looked at. `tokens_per_day` must therefore be at
least `max_tokens` plus the bytes of the largest body plus 512 plus 32 for each
message of the largest request the agent may send, or that request is refused
for good: a prompt of 100 KB needs a budget above 100000 tokens plus
`max_tokens`. The start of the request is then written to the
audit log with `reserved`; a request that cannot be written there is a 503,
its reservation is given back (nothing was sent), and the engine is never
asked.

When the request ends the reservation is settled and the call entry says
what the request was charged:

| How the request ended | Charged |
|-----------------------|---------|
| `ok`, and the engine reported both the prompt and the output tokens | The two counts together, at least the byte floor and at most the reservation |
| `ok`, and the engine reported one count or none | The whole reservation |
| `engine failed`, `timeout`, `client gone` or `refused` | The whole reservation |

A request is charged at most what it reserved, whatever the engine reports: an
engine that reports more than the reservation, or a count of 2^53 by mistake,
is charged the reservation, so no report can end an agent's day. The sum of
the charges of the admitted requests is therefore never more than the sum of
their reservations, which fitted the budget when they were admitted.

What this does not promise: the reservation is an allowance and not a bound on
what an engine does. An engine whose template or system prompt adds more than
the allowance to a request can make it use more tokens than it was charged.
The charge is what was reserved, and the engine's real use is not capped by the
meter. An engine that reports too little is charged the floor and no more
(`KNOWN_LIMITATIONS.md`).

The byte floor is the least a request can have cost: an eighth of the bytes
sent to the engine and an eighth of the bytes of the reply's text (content,
refusal, reasoning, tool call arguments and the text of a completion), each
rounded up. An engine that reports no tokens, or fewer, is charged the floor,
and a reply that is long for its report is not free.

A reservation is never given back for a request that reached the engine, whatever
happened to it: a request that was cut, that the client left or that the engine
failed may have used all of it, and the gateway cannot prove it did not. The one
refund is for a request that never left the gateway, as above. When a
settling to less than the reservation cannot be written to the file, the whole
reservation stays charged. A settling that fails for any reason (the file, the
memory, a defect) leaves the whole reservation charged, gives the request's
place back and writes the call entry with that charge; an interrupt is raised
again once the place is back and the entry is written, and one raised for a
request given up on while its engine had not answered reaches the handler, which
gives back the request's own place while the engine's thread may still hold its
own: for a moment the proxy can hold one request more than its places. An
interrupt that falls inside the change of an agent's counts, before its write,
can leave that partial change in memory; the file and the entries are whole, and
a restart counts from them.

An agent or a model whose name the audit log would mask (the name of an agent
is also held to the rule of `AGENT_IDENTITY.md`) is refused with `name`, since
a rebuild could not find its counts under it.

### The rate

`requests_per_minute` is a fixed window of 60 seconds, counted for the agent
and for each model. A window starts at the first request admitted after the
last window ended. The request that would be one over the limit is refused;
once 60 seconds have passed since the window began, the next request starts a
new one. Windows are in memory and on the meter's clock (The period and the
clock): a restart gives every agent a new window, so an agent can have the
limit twice in a minute across a restart, and a fixed window allows up to
twice the limit across the edge of two windows. A request refused for its
budget or its rate is not counted.

### Refusals

| Reason | Status | Message | Retry-After |
|--------|--------|---------|-------------|
| `rate` | 429 | `rate limit exceeded` | 60 |
| `budget` | 429 | `token budget exceeded` | The seconds left in the day, at least 1 |
| `over budget` | 400 | `request too large for budget` | None |
| `name` | 403 | `name not permitted` | None |
| `meter failed` | 503 | `unavailable` | None |

The rate is looked at before the budget, and both before a place is taken,
so a request that is over either then holds nothing and the engine is asked
nothing, not even its model list. `no place` keeps its own words (`too many requests`).
Each is a folded `gateway_refused` entry like the others. A `Retry-After`
holds a number of seconds and nothing of the agent's counts or windows. The
reason `meter failed` is a request the meter could not write the file for
(a full disk): the request is refused and nothing is held. A request that
reserves more than the whole budget would be refused again whenever it was
tried, so it has no time to wait.

### The period and the clock

The period is one UTC day. The meter reads the wall clock when it starts and
follows a clock that no setting of the wall clock moves after that
(`CLOCK_BOOTTIME`, else `CLOCK_MONOTONIC`, so time the machine is suspended
counts), so a step of the wall clock (a
correction, a wrong setting) while the gateway runs moves no day: it
refunds nothing and charges nothing twice. A day ends 86400 seconds of run
time after midnight by the clock at the start, so over a long run it can
drift from midnight by the corrections the wall clock took.

The latest time the meter saw is kept in the file, and is believed as far as
the audit log shows it: no more than 300 seconds past the greatest time (`at`)
the log's meter entries carry for the file's epoch (which must be the log's
last), and with none, or for a file of another epoch, not at all, so a file
edited to name a later time moves the day by no more than that. The entries
carry the meter's own time and not the stamp the audit log puts on them, which
is the wall clock's: an entry written after the clock was set back, or by a
clock that was wrong, says nothing of the meter's time.

With the file in place, a start with the wall clock behind the time it names by
at most one day takes that time, on the day it names, so no day is entered twice
by a clock that was set back a little; the day then begins and ends up to a day
away from UTC midnight until the clock passes the later time. A start with the
clock further behind is refused. So is a start with the clock before 2026-01-01
UTC, which is where a board with no battery-backed clock begins (1970) until the
time is set. Both are the refusal `clock`: the kernel does not start (Starting
the gateway), a proxy built with no meter of its own is not built (`meter`) and
the log of the process says `the meter does not start: the clock is not set (set
the clock, then start the gateway)`. That line is all there is of it: no audit
entry is written, since the meter that would count it is the one that did not
start. An operator sets the clock first and starts the gateway after it is set.
When the file's latest time is more than a day ahead of the clock once it is
right (a clock that was wrong in the other direction), the operator stops the
gateway, moves `sovereign/gateway/usage.json` aside and starts it: the day is
counted again from the audit log (`file missing`). With the file moved aside, or
a file of another epoch, the day of the start follows the clock, whatever it is
after 2026-01-01.

Every day the meter is on is counted from the audit log: the day of the start,
and each day it later rolls into at midnight by that clock. When the
meter enters a day, the first request of that day reads the log for the requests
whose entries name the day (`day`) and takes them at the greater of the counts
in memory and the log's, per agent and model; the requests that come with it wait
for that, and the log is read once for a day. A day is therefore never begun
from zero while the log shows requests for it, and a clock that is set back, put
right, or wrong in either direction cannot give a day's budget again. A log that
cannot be read at a rollover turns requests away (`meter failed`) until it can
be. A start on a later day drops the counts of the earlier one. The rebuild
counts a request on the day its entries name (`day`, the meter's day), whatever
the wall clock stamped on them.

The meter does not ask whether the clock is synchronised, and the repository has
no service file to order the gateway after the clock. A board whose clock begins
at a stale time after 2026-01-01 (the time a service keeps in a file, for one)
starts the gateway on that time; when the clock is then stepped forward, the
meter's day, which follows that clock, runs behind the real day, and a
restart after the step is on a day with a new name: the counts of the earlier
name are dropped and the real day starts with a whole budget on top of what was
spent, which is up to one extra budget. Start the gateway after the clock is
set and synchronised (under systemd, after `time-sync.target`). The choice made
here is to document this and to add no check: the portable ways to ask the
kernel are not in the repository's use, and a check that read wrong would stop a
gateway that could count.

The requests made under a clock that was a year ahead carry a day a year ahead.
A start after the clock is corrected does not count them, and a meter that runs
into that day, a year later, counts them from the log, which only over-counts. A
process of the kernel's own user can write a file naming a time up to 300 seconds
past the greatest `at` again after a clearing; moving the file aside clears it
again.

### The file

`sovereign/gateway/usage.json` holds the day's counts by agent and model, the
latest time seen, a reason a rebuild asks to be recorded (`pending`) and two
numbers that tie it to the audit log. The directory is the kernel user's with
no access for others, and so is the file (mode 0600). It is replaced whole
through a synced temporary file, a rename and a sync of the directory, as the
kernel's other state files are, so a stop at any step leaves the file as it was
or as it will be and never half written. A file that is a link, another user's,
open to others, not a regular file, over 4194304 bytes, not of the form, or
that holds a name that is not an agent's or a model's, refuses the start
(`meter`): the meter does not read a file it cannot vouch for. It holds no
prompt, no reply and no key, only names and counts.

`sovereign/gateway/usage.lock` is locked for as long as a meter runs, with an
open file description lock (`F_OFD_SETLK`, Linux 3.15), which belongs to one
open file. Two meters of a store are therefore never both built, in one process
or in two: the second is refused with `store unusable`, and its refusal, its
close or its drop does not release the first one's lock. A system without
these locks builds no meter. The lock file is the user's and private, and not a
link. A `Proxy` closes the meter it built when it fails to build and when its
service stops (`close()`), and a meter the caller gave it is the caller's to
close; a meter that is dropped lets go too.

Each change takes the next sequence number. The `gateway_request` and
`gateway_call` entries carry the file's `epoch` (16 hex digits made once, the
first a letter, as an identifier the audit log's masking could take for a
number is not one), `seq` and `state` (the SHA-256 of the counts). The file is
written before the entry that names it, so the file is not behind the log.

At each start the meter reads the audit log for the last epoch and the highest
sequence number it holds, and trusts the file only when it is the log's epoch,
not behind that number and, where it is equal, hashes to the log's state. A
log that holds no meter entry has no epoch to judge the file by: a file when
the log holds no meter entry at all (a gateway killed between its first file
and its first entry, a log lost or replaced, a file copied in) is kept at its
counts of the day, in the file's own epoch and number, its latest time is not
believed, and
`gateway_meter_rebuilt` is recorded with `not in the log`: a lost log does not
give the day's budget again. A file may be ahead of the log, by any
number of changes: a request that was killed between its file and its entry
leaves exactly that, and so does an audit log that cannot take entries while
requests are turned away. A file ahead is not taken as it is: the day is also
counted from the log, and each agent and each model is kept at the greater of
the file's and the log's counts. A file that an honest kill left is at or
above the log, so it is kept as it is; one that is below it (made to claim a
higher number with low counts, or a settling whose call entry was lost) is
raised to the log's, which can only count more. Otherwise the day's counts are
built again from the log and written, and `gateway_meter_rebuilt` is recorded
with the reason:

| Reason | The file is |
|--------|-------------|
| `file missing` | not there, and the log holds meter entries |
| `older` | of the log's epoch and behind its highest number |
| `foreign` | of another epoch than the log's last, or numbered at the most a file may hold |
| `edited` | at the log's number with counts that do not hash to its state |
| `ahead` | ahead of the log, with counts below the log's for an agent or a model |
| `not in the log` | there, and the log holds no meter entry at all: kept at its counts of the day |

The reason stays in the file (`pending`) until the entry is in the audit log:
a start that could not record it, or a kill between the file and the entry,
records it at the next start. A kill between the entry and the clearing of the
file records the same reason twice.

What remains: a process of the kernel's own user can write a file of the
log's epoch whose counts are above what the log holds, which only makes an
agent's budget smaller, or whose time is up to 300 seconds past the greatest
time the log's entries carry, which moves the edge of the day by no more, and it
can write the
audit log itself. On a log with no meter entry, a file of any epoch and counts
stands (`not in the log`), which leaves no more budget than no file; a person who can
replace or cut the log and remove the file starts the day from zero, which the
meter cannot tell from a first start. None of this is reachable from a sandboxed agent or a key
(`KNOWN_LIMITATIONS.md`).

To clear any file that a start refuses, or that holds an agent to counts that are
wrong, stop the gateway, move `sovereign/gateway/usage.json` aside (keep it) and
start the gateway: the day is counted again from the audit log
(`file missing`), as far as the log holds it and by the time the log shows.

The rebuild counts each request of the day (by the `day` its entry names) as the
charge of its call entry, and as its whole reservation when it has none. It
goes on in the log's epoch and numbers. It cannot hold a reservation whose
entry was never written, so a file lost in the same moment as a kill between
a file and its entry undercounts by that request (`KNOWN_LIMITATIONS.md`). The
check of the file against the log is made at the start; a file replaced while
the gateway runs is not looked at, and the next change overwrites it from
memory. A log over 1 GiB, with a line over 1 MiB, that is not a regular file, or
with a line of a request, a call or a rebuild that is damaged (above) cannot be
read, and no proxy is built on it (`meter`); with `NGARI_GATEWAY=1` the kernel
does not start (exit 2).

Each start, each rollover at midnight and each `gateway usage` reads the whole
log under its shared lock, which holds off the appends of the audit log (and so
the kernel's calls that wait to append) for as long as the read takes, and at a
rollover every other request of the gateway waits at most 120 seconds for the
read, then is refused (`meter failed`, 503). The request that reads waits for
the whole read, and before it for the shared lock on the audit log with no time
limit. A request that is admitted by the check just before a midnight and
reserves just after it does that read while it holds its place of the engine,
so it can hold the place for as long as the read takes. A read of 200000 lines (66 MB) took
about 5 seconds here (about 2 seconds before the hash of each line was checked),
some 38000 lines a second; a log at the limit of 1 GiB would take about 85
seconds here and several times that on a Jetson. A read that outlasts the wait
for it (`SCAN_WAIT`, 120 seconds) refuses the requests that wait, with
`meter failed`: the gateway fails closed on a log too large to count in time. A read that fails, for any reason, is held against the requests that follow
it for 5 seconds, which are refused at once, and the log is read again after that. The
log is not rotated, so a gateway that is running when its log passes 1 GiB
refuses every request from the next midnight on. A line that names a request, a
call or a rebuild and is not an entry, with an entry after it, or an entry of
those whose hash is not its own, makes the log unreadable (`log unreadable`):
the requests are refused, and no proxy is built on it. The audit log's own
tools never mend such a line (`docs/AUDIT_LOG.md`). A line whose action word
was edited to another is not read by the meter and is caught by the chain
check of the key (`log broken`). A torn last line a crash left is not read and
counts for nothing; the next append sets it aside. `Meter.usage()` and the file show the counts
of a day the meter has rolled into only once the first request of that day has
counted it from the log.

### What a crash costs

The worst case is a full reservation charged for a request that did not
finish. A kill before the reservation is written charges nothing and the
request was never sent. A kill after it, at any step, leaves it charged in
full: the file is replaced before the request goes on, and a request in
flight when the process dies is a `gateway_request` with no `gateway_call`
and stays charged in full for the rest of the day, however much of it ran.
A kill after the settling is written leaves the settled charge. A restart
never finds fewer tokens than the requests the meter had admitted hold, each
at its charge once it is settled and at its reservation until then, which
`tests/test_crash_points.py` checks by stopping and killing the meter at every
durable step.

### Concurrency

One lock guards the counts and the file, and the lock of the store keeps a
second meter from counting for it. A meter that has been closed (its service
stopped while a request was still running) writes nothing: a late settling keeps
its whole reservation charged and the file stays as the meter that took its
place has it. The lock is held for a change and
its write, and never while the audit log, the engine or a client is touched,
and the meter takes no other lock: the proxy's own lock and the kernel's
call lock are taken outside it and never inside. A request waits for another's
write, which is a synced file and a rename.

### `gateway usage`

`python -m core.kernel gateway usage` prints each agent's tokens and requests
for the day and for each model, and whether the audit log agrees with the
file. It reads two files and writes nothing, needs no key and no card, and
works while the gateway runs:

    usage for 2026-12-08 (UTC)
    CEO: tokens 1432, requests 12
      llama3.1:8b: tokens 1432, requests 12
    the audit log agrees with the file

It prints the latest day the file holds, which is not today when the gateway
has not counted today. With the file absent or empty it prints `no usage
recorded` and the line on the log. A FIPS mode that the libraries do not meet
is checked first and refuses with `usage:` and its words, exit status 1.

A file the log does not agree with (not one a few changes ahead) is reported
with its reason, and the gateway counts the day again at its next start. A
file when the log holds no meter entry is reported with `not in the log`: the
gateway keeps the file's counts for the day the start is on and records them. A name
in the file is printed only when it is an agent's or a model's name. A file or a log that cannot be
read is an error and no line is printed (`usage: store unusable` or `usage:
log unreadable`).

### Limits of the meter

| Limit | Value |
|-------|-------|
| Bytes of a prompt taken as one token, for a reservation | 1 |
| Allowance for a request, and for each message | 512 and 32 tokens |
| Bytes taken as one token, for the floor of a charge | 8 |
| Window of the rate | 60 seconds |
| A clock behind the latest time seen that a start keeps | 86400 seconds |
| The earliest clock a start accepts | 1767225600 (2026-01-01 UTC) |
| Seconds past the greatest time of the log's meter entries that a file's latest time is believed | 300 |
| The least sequence number a file may not hold | 9007199254739968 |
| The file | 4194304 bytes, 4096 agents, 256 models for each |
| The audit log read at a start | 1073741824 bytes, a line of 1048576 |

## Starting the gateway

`python -m core.kernel` starts no gateway unless `NGARI_GATEWAY` is `1`. With
it unset, empty or `0` the kernel holds no gateway socket and no lock on the
gateway's store. Any other value stops the start before the kernel is built
(exit status 2, `Cannot start: NGARI_GATEWAY must be 1, 0 or unset`). A kernel
asked to start the gateway does not run without it: when the gateway cannot be
built the kernel exits with status 2, writes no `kernel_started` entry and
leaves nothing bound. When `gateway_started` cannot be written (`not
recorded`), the kernel exits with status 2 after its `kernel_started` entry
and stops the gateway.

### The settings

| Setting | Meaning | When it is not valid |
|---------|---------|----------------------|
| `NGARI_GATEWAY` | `1` starts the gateway | Any value but `1`, `0` or empty stops the start |
| `NGARI_ENGINE_ADDRESS` | The engine: `127.0.0.1:PORT` or `[::1]:PORT`, a port from 1 to 65535. Unset or empty is `127.0.0.1:11434`. The kernel starts the proxy for Ollama | `engine address` |
| `NGARI_ENGINE_UID` | The users that may own the engine's port (The engine). Unset is the kernel's own user and root | `engine uid` |
| `NGARI_GATEWAY_GROUP` | A group that may reach the socket's directory (The socket and who may connect) | `group unknown` |
| `NGARI_GATEWAY_MIN_TOKENS_PER_SECOND` | The speed the engine is taken to keep (The engine) | `min rate` |

The store must also have a pinned signing key for models (`MODEL_SIGNING.md`),
the API service's policy file `api_policy.json` (`API_SERVICE.md`), and a
clock that is set. The address is a literal: a name, another loopback address
or any other host is refused, whatever `NGARI_AIR_GAP` says. The kernel
builds the proxy with no registered model files, so a model is checked by the
digest Ollama reports; llama.cpp's server and vLLM are served only by a
`Proxy` an application builds with model files (`KNOWN_LIMITATIONS.md`).

### Why the gateway does not start

The kernel logs `Cannot start: NGARI_GATEWAY=1 and the gateway cannot be
started (WORDS)` and exits with status 2. Each reason is one fixed phrase. It
names no path and holds nothing the environment or a file said. The words are
for a person; scripts match on the reason of the first column.

| Reason | What does not check |
|--------|---------------------|
| `already started` | The kernel has a gateway: one is built for a kernel |
| `signing off` | No signing key is pinned and `NGARI_REQUIRE_SIGNED_MODELS` is unset, so the proxy would refuse every model |
| `policy missing` | `api_policy.json` is not in the store |
| `engine address` | `NGARI_ENGINE_ADDRESS` is not a loopback literal and a port |
| `engine uid` | `NGARI_ENGINE_UID` is not a list of user ids |
| `min rate` | `NGARI_GATEWAY_MIN_TOKENS_PER_SECOND` is not a number from 0.1 to 100 |
| `clock` | The meter does not start on a clock that is not set (before 2026-01-01 UTC, or behind the latest time the log shows): set the clock first, then start the gateway |
| `run keys` | The keys of runs an earlier kernel left (it was killed in the middle of a run) cannot be revoked: the audit log cannot be read |
| `meter` | The meter cannot be built: another meter holds the store, or its file or the audit log cannot be used |
| `not recorded` | The start cannot be written to the audit log, or the proxy cannot write the entry that records a rebuilt meter |

The reasons of the service (The socket and who may connect), among them
`socket in use` for a second gateway on the same store and `policy malformed`
for a policy that does not check, stop the start as they are. A gateway that
is not built leaves no socket, no lock on the store and no thread: what was
bound before the failure is stopped. The service is built first, then the
meter and the proxy; the gateway serves, and `gateway_started` is written,
once the kernel has started and its agents are registered.

### Stopping

`kernel.stop()` ends the gateway first, before it takes its call lock and
before the API service, so that no request is under way while the kernel
stops. The order is the runs' connections, the service (its connections, its
socket, the refusals not yet written and `gateway_stopped`), the proxy and then
the meter, which lets go of its lock on the store. Each step runs whatever the
one before it did, and a step that fails is logged by at most the name of its
error, so no failure leaves the socket or the lock behind or stops the
kernel's own stop. A second stop does nothing. Called in a thread that holds
the kernel's call lock, a stop is a `RuntimeError`, as the service's own is. A
kernel that is killed leaves its socket, which the next start removes, and no
lock: the store's lock goes with the process.

### Runs of agent code

Agent code run through the launcher reaches the gateway through a socket pair
the kernel's process makes for the run, and in no other way. `build_gateway(kernel)`
(`core/kernel/gateway/start.py`) gives the `Gateway`, which `python -m
core.kernel` builds the same way when `NGARI_GATEWAY` is `1`; its
`launcher.run(agent, code, timeout=None, seccomp_level=None)`
(`core/kernel/gateway/launch.py`) takes the place of
`BwrapSandbox.execute_python` for an agent: it gives a `SandboxResult`, and
raises `LaunchError` with one of `not serving`, `too many runs`, `no sandbox`,
`agent` (the agent's manifest does not check now) or `key` when the run was not
started. The launcher starts no more than 8 runs at a time. The kernel's own
start runs no agent code: an application that holds the `Gateway` calls the
launcher.

For each run the launcher:

1. mints a key for the agent: for the kernel's own user id, good for the run's
   timeout and 60 seconds more (and never past the agent's manifest), with no
   renewal. It is minted by the kernel's
   process, so no card signs it, and it counts as any key does, by a keyed
   `gateway_key_minted` entry that names the kernel as the actor and carries
   `run`. The agent's manifest must check;
2. makes a socket pair, passes one end to the sandbox as an open descriptor
   under the same number, and keeps the other;
3. binds the client (`gateway/client.py`) read-only at
   `/ngari/ngari_gateway.py` and sets `PYTHONPATH=/ngari`;
4. gives the run `NGARI_GATEWAY_FD`, the descriptor's number, and
   `NGARI_GATEWAY_KEY`, the run's key, in its environment;
5. serves the run's requests (below) until the run ends;
6. when the run ends, whatever ended it (its code, a crash, its timeout, a kill,
   an error of the sandbox), closes its end, revokes the key with a
   `gateway_key_revoked` entry of reason `run`, and drops the key's record
   from `keys.json`, so that a store with a thousand runs holds no more than
   one with none.

The run's key is a secret in the run's own environment: the agent's code can
read it and print it. It is no more than the agent's own key would be, it is
the key of one run for one agent, and it ends with the run. A kernel that is
killed in the middle of a run cannot revoke it: it expires 60 seconds after
the run's timeout, and the next start of the gateway revokes every run key
that is still alive (not revoked, whether or not its time is over), with one
`gateway_key_revoked` entry of reason `run` for each (a key an operator minted
is left alone). It works only for the kernel's own user id, and, while the run
lasts, on the socket's path for any process of that user id that the policy
lists.
lists.

The gateway serves one request for each connection, and a run sends one
request after another. The launcher therefore makes a connection to the
gateway for each request: it reads the framing of the request (the head and
its `Content-Length`), forwards its bytes to a new connection of
`GatewayService.serve_connection`, relays the reply until the gateway has
ended it, and waits for the next request. It reads the framing of a reply
(`Content-Length`, or chunks) and nothing of the content of either. A link
holds no connection to the gateway while the run sends nothing. A reply the
gateway cut short, such as a stream whose end could not be recorded, reaches
the run as a closed connection and not as a reply that never ends. A run that
closes its end, or is killed, while its request is served, ends that request
as a client that is gone does: the gateway's connection is closed and the
engine's request ends. A run that does not read what it is sent for 10 seconds
is given up on in the same way, and a request that does not arrive whole
within 40 seconds ends the link. A run that sends more than 65536 bytes ahead
of the reply it waits for ends the link too.

`serve_connection` takes only the key of the run: the connection is the
launcher's own, made with `socketpair()`, and only the kernel's process can
make one, so the policy's list of user ids (The socket and who may connect)
does not apply to it and no peer credentials are looked at. A request on it
that carries another key, even one the agent holds, is refused with the one 401
and the reason `bad key`. The limits of the service hold as for any
connection: 16 connections at once, the deadlines, and for the proxy 2 places
for each agent and 8 in all. The entries are the proxy's, written as
`agent:NAME` from the key, with the kernel's user id and a `pid` of 0: the run
is not one process the kernel can name. The meter counts the run's requests as
it counts any other.

### What a run can and cannot reach

| From a sandboxed run | At `restricted` | At `strict` | At `allowlist` |
|----------------------|-----------------|-------------|----------------|
| The gateway through the descriptor | Yes | Yes | Yes |
| The gateway's socket path | No: the path is not mounted (`FileNotFoundError`) | No: `socket` is refused (`PermissionError`) | No: the run is killed at its first `socket` |
| `127.0.0.1` and an engine's port | No: the run's network namespace has no engine and no route | No: `socket` is refused | No: the run is killed at its first `socket` |
| The connection of another run | No: each has its own pair, key and descriptor | | |

Reading and writing a descriptor are `read` and `write`, which no seccomp level
refuses, so the run needs no `socket` and no `connect`. The client opens no
socket and imports no module that does. The runs with no filter (`""`) have a
network namespace of their own and the same refusals as `restricted`.

A process of the host is not confined by any of this. It reaches the socket's
path when the policy gives its user id the group `gateway` and it holds a key,
and it reaches an engine's loopback port with no key at all (The proxy, What
the proxy does not do). The posture check `engines_bypass` fails while an
engine listens where a host process can reach it (`POSTURE.md`).

### The client

`import ngari_gateway` in a run gives the client of `core/kernel/gateway/client.py`,
a standard-library file that opens no socket:

    import ngari_gateway
    reply = ngari_gateway.chat("llama3.1:8b", [{"role": "user", "content": "hi"}])
    print(reply["choices"][0]["message"]["content"])
    for chunk in ngari_gateway.chat("llama3.1:8b", messages, stream=True):
        print(chunk["choices"][0]["delta"].get("content", ""), end="")
    ngari_gateway.models()   # the names the agent may use

| Call | Gives |
|------|-------|
| `chat(model, messages, *, timeout=3600, **options)` | The parsed reply of `POST /v1/chat/completions`, or with `stream=True` an iterator of the parsed chunks |
| `complete(model, prompt, *, timeout=3600, **options)` | The same for `POST /v1/completions` |
| `models(*, timeout=3600)` | The list of model names of `GET /v1/models` |
| `Client(fd, key)` | A client of a descriptor and key: the module's functions use the run's own |

The options are the fields the proxy takes (The proxy, The request). A call
that does not give a 200 reply raises `GatewayError`, with `reason`, `status`
for a status of the gateway and `message` for the fixed words of its error body:

| `reason` | When |
|----------|------|
| `no gateway` | The run has no `NGARI_GATEWAY_FD` and `NGARI_GATEWAY_KEY` |
| `status` | The gateway answered with a status other than 200 (`status` and `message` say which) |
| `stream` | An error event ended a stream, or the stream ended with no `[DONE]` |
| `timeout` | The call took longer than its `timeout`, 3600 seconds by default |
| `closed` | The gateway closed the connection, or it was cut short |
| `bad reply` | The reply is not in the form, or is over 9 MiB (a stream, 33 MiB) |
| `request too large` | The request is over 4 MiB: nothing was sent |
| `busy` | A stream of the client is not read to its end |
| `broken` | An earlier call failed, or a stream was closed before its end: the connection is of no more use |

It sends one request at a time. A stream is read to its end before the next
request. A call that failed in the middle leaves the connection in a state the
client cannot tell, so every later call says `broken`. While the gateway is
stopped for the audit log a call raises `GatewayError` with the reason
`status`, the status 503 and the message `unavailable`: the client keeps no
`Retry-After` and does not wait. The client does not
retry and does not reconnect, and the key is in no error, no `repr` and no
output of the client.

## Stopping the service

`stop()` of the service waits for the connections that are running, streams
included (it shuts their connections down, and a stream ends as a client that
is gone), writes the refusals not recorded and then `gateway_stopped`; a
service stopped for the audit log writes its `gateway_audit_failed` entry before
the refusals. It waits up to 30 seconds for each of its two threads and up to 30
seconds in all for the connections. It takes locks and joins threads, so it
is not for a signal handler: a handler sets a flag and the code that runs the
service calls it. Called in a thread that holds the kernel's call lock it
raises at once. `start()` is called once. The kernel stops the whole gateway in
the order of Starting the gateway, Stopping.

## What it does not do

The limits are in `KNOWN_LIMITATIONS.md`: a budget and a rate that follow the
engine's counts and a window kept in memory, a host
process can reach an engine directly, the proxy knows a model by what the
engine reports, a refusal reaches the audit log up to a window late, the
service stops for an audit entry it cannot write and starts again on its own,
a run's key is in the run's environment, the client is small, and the kernel
starts the proxy for Ollama only.
