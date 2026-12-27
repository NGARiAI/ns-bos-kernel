# API service

`NSBOSKernel` is a library: code that imports it calls it, and nothing checks
who is calling. The API service lets another process of the kernel's own
user, or of root, call some of the kernel's methods. The kernel listens on a
Unix socket, the operating system says which user each peer runs as, and a
policy file says which groups of methods that user may call. Every call and
every refusal is written to the audit log with the peer's uid and pid. The
service separates no other user from the kernel (Who may connect, below).

The service is off by default. It is not a network service: the socket is a
file, and the kernel holds no TCP or UDP socket with the service on or off.

## Turning it on

Set `NGARI_API_SERVICE=1` and start the kernel with `python -m core.kernel`.
Only the value `1` turns the service on, with spaces around it ignored
(` 1 ` turns it on too); unset, empty or `0` leaves it off.
Any other value, such as `true` or `yes`, stops the start: the kernel logs
`Cannot start: NGARI_API_SERVICE must be 1, 0 or unset`, exits with status 2
before the kernel is built, and writes no `kernel_started` entry.

With `1`, the kernel serves on `$NGARI_DATA_DIR/sovereign/run/api.sock`
and logs `API service: on` with the number of uids in its policy. The
socket is bound ahead of `kernel_started` and served once the kernel has
started and its agents are registered. When the kernel stops, the service
stops first, waits up to 30 seconds for a call that is running, and removes
the socket (Stopping, below).

A kernel asked to offer the service does not run without it. If the policy,
the directory or the socket does not check, the kernel logs
`Cannot start: NGARI_API_SERVICE=1 and the API service cannot be offered`
with one of the reasons below, exits with status 2 and writes no
`kernel_started` entry. The reason names no path and holds nothing read
from a file.

| Reason | What does not check |
|--------|---------------------|
| `directory in the sandbox` | The data directory, its links resolved, is under `/usr`, `/lib`, `/lib64`, `/bin` or `/sbin`, which the sandbox binds read-only for agent code |
| `directory unusable` | `sovereign/` or `sovereign/run/` cannot be opened as a directory, or is a link, or a directory above `sovereign/` cannot be opened |
| `directory owner` | `sovereign/` or `sovereign/run/` belongs to another user |
| `directory mode` | `sovereign/` or `sovereign/run/` can be read, written or searched by the group or others |
| `policy unreadable` | The policy file is a link, or cannot be opened or read |
| `policy not a regular file` | The policy is a pipe, a device or a directory |
| `policy owner` | The policy file belongs to another user |
| `policy mode` | The policy file can be read or written by the group or others |
| `policy too large` | The policy file is over 64 KiB |
| `policy malformed` | The policy is not JSON of the shape below |
| `policy version` | `version` is not the number 1 |
| `policy uid` | A `uid` is not a whole number from 0 up |
| `policy duplicate uid` | A uid is listed twice |
| `policy unknown group` | A group is not `read`, `write`, `agents`, `gateway` or `console` |
| `policy console uid` | The group `console` is given to uid 0 or to the kernel's own uid |
| `policy console groups` | A uid that holds `console` holds another group too |
| `socket path taken` | Something that is not a socket of the kernel's user holds the socket's name |
| `socket in use` | A connection to the socket there is not refused: another process may be serving on it |
| `socket unusable` | The socket cannot be bound or its directory examined |
| `socket mode` | The bound socket is not a mode 0600 socket of the kernel's user |

## Who may connect

The kernel makes `sovereign/run/` with mode 0700 and the socket with mode
0600, both owned by the user the kernel runs as, and checks both after the
bind. A directory or socket that another user owns, or that the group or
others can use, stops the start. A socket left by a kernel that was killed
is removed only when it is a socket of the kernel's user and a connection to
it is refused.

For each connection the kernel reads the peer's process id and user id from
the operating system (`SO_PEERCRED`). The peer does not supply them. A
connection with no credentials is refused. The uid is looked up in the
policy, and a uid the policy does not list is refused without its request
being read.

The socket is inside the data directory, which is owner-only, so only
processes of the kernel's own user and root can open it. The service
records every call with the caller's uid and pid and holds each caller to
the groups its uid holds. It gives no separation from the kernel's own user
and root: both can read the policy, the keys and the store without it. A
policy entry for any uid other than the kernel's own or 0 cannot connect
today. A client under another uid needs the socket outside the data
directory, opened to it through a group. That is built for the management
console only, on its own socket with its own methods (`CONSOLE_API.md`); this
service's socket stays owner-only.

### The policy file

`$NGARI_DATA_DIR/sovereign/api_policy.json`, a regular file owned by the
kernel's user with mode 0600 or tighter. For a kernel that runs as uid
1000, giving root the `read` group:

```json
{"version": 1, "clients": [{"uid": 1000, "groups": ["read", "write"]},
                           {"uid": 0, "groups": ["read"]}]}
```

- With no policy file, the kernel's own uid may use `read` and `write`.
  When the kernel runs as another user, root can still open the socket,
  and the service refuses it as `uid not allowed`.
- A policy file replaces that default: a uid it does not list is refused,
  the kernel's own included.
- A uid with an empty `groups` list may connect and call nothing.
- A uid is a whole number from 0 to 4294967294.
- The file holds `version` and `clients` and each client `uid` and
  `groups`; any other field, a key named twice in one object, and a
  number that is not finite, stops the start.
- The file is read once, when the service is bound. A change takes effect
  at the next start of the kernel.
- The kernel never waits on the file and follows no link to it.

Write it as the kernel's user, for example:

```bash
install -m 600 /dev/null "$NGARI_DATA_DIR/sovereign/api_policy.json"
```

and then put the JSON in it.

## Methods

| Group | Methods |
|-------|---------|
| `read` | `get_status`, `read_data`, `read_events` |
| `write` | `store_data`, `delete_data`, `publish_event`, `create_task`, `permit_tool` |
| `agents` | `register_agent` |
| `gateway` | None: the group lets a uid connect to the local AI gateway (`GATEWAY.md`) |
| `console` | None: the group lets a uid connect to the console's socket (`CONSOLE_API.md`). It is given to no uid 0, no kernel uid and no uid that holds another group |

No other name can be called: a private method, an attribute and a name
with underscores at both ends are refused as `unknown method`. Key
commands, signatures, and operator and role changes stay at the command
line, where the card gate is. `subscribe_event` takes a callback and is not
offered. `start`, `stop`, `tick` and `inference_manager` are not offered.

The arguments of a call are the named parameters of the kernel's method and
no others. `by`, the id of the agent that acts, is passed on unchanged, so
the kernel checks the agent's manifest exactly as it does for a library
call (`AGENT_IDENTITY.md`), and `register_agent` still needs a manifest
that checks. `create_task` takes `priority` as its number, 0 to 3.

`by` is a claim. The service passes it on and does not bind a uid to an
agent: a caller that holds the method's group may name any registered
agent, and the kernel then holds the call to that agent's manifest.

Calls run one at a time, under the same lock as the kernel's own `tick`.
In the thread that holds that lock, the kernel's `tick` and `stop` are
refused, also while a stop is under way: a subscriber that a call over the
socket reaches, and that calls either, gets a `RuntimeError` and the
kernel logs `tick() and stop() are refused inside a call of the API
service`. The runtime catches an error a subscriber raises and logs
`Subscriber callback failed`, as it does for any subscriber, so the call
goes on and the other subscribers get the message. A `tick` from another
thread waits for the lock up to 30 seconds; then it does nothing, logs
`tick() did nothing: the call lock is not free` and raises `CallLockBusy`,
a `TimeoutError`. The kernel's run loop goes on to its next tick past that
error and no other. The next tick that runs writes one `tick_skipped`
entry with the number of ticks skipped and the seconds since the last
tick that ran (`AUDIT_LOG.md`).

A call holds the lock for as long as it runs, its subscribers and any
inference they start included. A retention sweep, a signed checkpoint or
a key rotation that falls due while a call runs waits for it: it is late
by up to the longest call plus about 90 seconds: the 30 seconds a tick
waits for the lock and the minute the run loop sleeps between ticks
(`KNOWN_LIMITATIONS.md`). The lock is not fair: calls that follow one
another can take it ahead of a waiting tick, so several ticks in a row
can be skipped. A count of skipped ticks not yet written when the kernel
stops is written ahead of `kernel_stopped`; one pending when the process
ends without a stop is lost.

A stop from a thread that a subscriber starts is not refused, because
that thread does not hold the lock: it waits as any stop does (Stopping,
below) when the subscriber waits for it.

## Stopping

The kernel's `stop` ends the service and then takes the call lock, so a
call still running ends before the kernel stops. The service waits up to 30
seconds for a running call to end; if the lock is still not free 30 seconds
after that, the kernel logs `Kernel stop: a call still holds the call lock`
and stops. A stop waits for a call up to 60 seconds in all. A call still
running after that goes on: its `api_call` outcome entry, and the entries
the call itself writes, can come after `kernel_stopped` in the audit log.

## Wire format

One connection carries one call. A message is a 4-byte big-endian length
and then that many bytes of JSON, at most 1 MiB (1048576 bytes) each way.

```
request   {"method": "store_data", "args": {"key": "k", "value": 1, "by": null}}
reply     {"ok": true, "result": null}
          {"ok": false, "error": "refused"}
```

`error` is one of four words, and nothing from the request or from an
exception is sent back:

| Word | When |
|------|------|
| `refused` | The peer's uid is not in the policy or does not hold the method's group, the connection has no credentials, or the kernel refuses the call (a manifest that does not allow it) |
| `unknown method` | The method is not in the table above |
| `bad request` | The length is over the limit, the request is cut short or not sent within 5 seconds, the body is not a request, an object in it names a key twice, a number in it is not finite (`NaN`, `Infinity`, or one as large as `1e999`), or the arguments are not the method's |
| `failed` | The call raised any other error, its result cannot be held in JSON or is over the limit, or one of its audit entries is not written |

A peer has 5 seconds to send its request, counted from the connection and
not from the last byte, and the service waits at most 5 seconds for the
peer to take the reply. Connections are served one after another, so one
peer that stalls holds up every other connection for up to 5 seconds while
it sends nothing and up to 5 more while it takes no reply
(`KNOWN_LIMITATIONS.md`).

An accept that fails is tried again every 0.2 seconds. The first failure
of a run logs `API service: a connection cannot be accepted` and the
accept that works after it logs `API service: connections are accepted
again`. Nothing limits how often these lines come: accepts that fail and
work by turns log two lines each time.

A result that cannot be sent is not undone: the call was made, and its
audit entry says `result withheld`.

`failed` does not say the call was not made. A call whose result cannot be
sent, or whose outcome entry is not written, was made: a client that sends
`create_task` again after `failed` makes a second task. Read what the call
changes before calling again.

## The client

`core.kernel.api_client.ApiClient` has a method for each method above, with
the kernel's parameters:

```python
from core.kernel.api_client import ApiClient, ApiError, socket_path

client = ApiClient(socket_path("/var/lib/ngari"))
client.store_data("orders-1", {"total": 5})
try:
    client.register_agent("Worker", "execution")
except ApiError as refused:
    print(refused.word)
```

A call the service does not do raises `ApiError`, whose `word` is the
service's word, or `bad reply` when the answer is not one the service
sends. A service that cannot be reached raises `OSError`.

## Audit entries

Each call that reaches a method writes two `api_call` entries, one with the
outcome `started` before the method runs and one with its outcome after,
and each refusal one `api_refused` entry (`AUDIT_LOG.md`, API service
entries). A call whose `started` entry is not written is not made and is
answered `failed`. The entries hold the method, the peer's uid and pid and
an outcome or a reason, and never an argument or a result. The entries the
call itself causes (`store_encrypted`, `agent_denied` and the others) are
written between the two, as for a library call.

## What it does not stop

- **Code in the kernel's own process.** It calls the kernel as a library
  and is not seen by the service.
- **Code running as the same uid as an allowed client.** The service
  identifies a uid, not a program or a person: every process of that uid
  is that client.
- **The kernel's own user.** A process of that user can open the socket,
  and can read and change the policy and every other file of the kernel
  without it.
- **Root.** Root can open the socket, and can read and change the policy
  and every other file of the kernel.
- **A peer in another user namespace** is seen under the uid the kernel's
  namespace maps it to, which is the overflow uid when there is none. A
  peer in a pid namespace the kernel cannot see is given pid 0, and is
  refused as `no credentials`.

Agent code runs in the sandbox, which has no path to the socket. The
sandbox binds `/usr`, `/lib`, `/lib64`, `/bin` and `/sbin` read-only and puts
an empty file system over `/tmp`, `/home`, `/root`, `/var`, `/run` and
`/mnt`; `/opt` is not there. A data directory under one of the bound
directories stops the start (`directory in the sandbox`). The service
compares the opened directory and each directory above it with the bound
directories, their links followed, by device and inode: the directory
checked is the one that is open, whatever links its path goes through.
Each directory above is opened as a path descriptor, which needs search
permission only, so an ancestor of mode 0711 is climbed. A bind mount of
a bound directory elsewhere is not seen. A caller that binds more into
the sandbox (`extra_ro_binds`) can bind the data directory, and the
service does not see that. A kernel with the service off does not run
this check: it is a check of the service.

## Tests that need real root

Most tests of who may connect give the service a peer's credentials in
place of the operating system. Six tests in `tests/test_api_service.py`
run a kernel as another user, give a file to another user, or check a data
directory as another user, and need real root. They are skipped, with the reason "needs real root", wherever the
suite runs as another user (`CI.md`):

- `test_a_process_of_a_uid_that_is_not_listed_is_refused_by_a_real_kernel`
- `test_a_process_of_a_listed_uid_is_held_to_its_groups_by_a_real_kernel`
- `test_a_run_directory_of_another_user_stops_the_service`
- `test_a_socket_of_another_user_is_left_and_stops_the_service`
- `test_a_policy_file_of_another_user_stops_the_service`
- `test_a_data_directory_below_a_search_only_ancestor_is_climbed_by_another_user`
