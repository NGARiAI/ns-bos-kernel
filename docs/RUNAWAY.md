# The runaway guard

An agent in a loop can spend model time and tokens with no end: it calls the
same tool again and again, cycles between a few calls that change nothing,
retries a call that keeps failing, or resends a growing history on every
step. The runaway guard limits what such an agent, or a wrong one, can cost
in one task. It stops spending at ceilings and holds a call that repeats
with no new result. It does not tell whether an answer is true, and it does
not make a model right.

`core/kernel/inference/runaway.py`; the hook is
`OllamaInterface.chat_with_tools(..., guard=...)` and
`InferenceEngineManager.chat_with_tools(..., guard=...)`, and the
scheduler's task scope (`TaskScheduler.execute_task`). Only the Ollama
client has the tool loop: the manager's `chat_with_tools` raises
`ValueError` for a named engine that has none.

## What it binds

The guard binds every task the kernel's scheduler runs, and each
`chat_with_tools` call its handler makes, with no guard passed: the
scheduler makes one for the task and the loop takes it from the task's
scope (Tasks the scheduler runs, below). An application that runs its tool
loop outside a task can pass a `Guard` itself; one that passes none there
is bounded only by the loop's own `max_iterations` and `max_tool_calls`
(`AGENT_RUNTIME.md`). An agent that runs as a host process and calls an
engine on loopback itself does not pass through the loop, and nothing here
bounds it (`KNOWN_LIMITATIONS.md`).

One `Guard` is one task. An application that makes one makes it from the
agent's task limits, `agent_manifest.task_limits(store, agent)`, and passes
the same guard to every `chat_with_tools` call of that task. Each of its
methods takes the guard's lock, so it may be asked from several threads
and no count is lost. It holds one reservation at a time, so the tool loop
sends one guarded request of a guard at a time: a second request, from
another thread, waits until the first has its reply or is cut, reading
the guard's time left every 0.05 s while it waits. The wait counts against
`task_seconds`: no time left is the `seconds` trip and the request is not
sent, and a wait longer than the time left when it began, on the
machine's monotonic clock, is the trip `fault`. A guard the loop cannot
keep a lock for (an object with no weak reference) is the trip `fault`.

## The limits

`Guard(limits, clock=time.monotonic)` takes a mapping of the eight task
limits a version 2 agent manifest can sign (`AGENT_IDENTITY.md`). A limit
left out takes its default. Each given one must be a whole number in its
range, so 0, `None`, `true` and a fraction are refused with `ValueError`,
as is any other key, and limits that are not a mapping are a `TypeError`:
no agent is ever unlimited.

| Limit | Unit | Default | Range |
|-------|------|---------|-------|
| `task_steps` | model requests in one task | 25 | 1 to 1,000 |
| `task_tool_calls` | tool calls dispatched in one task | 50 | 1 to 10,000 |
| `task_tokens` | prompt and output tokens in one task | 200,000 | 1 to 100,000,000 |
| `task_seconds` | wall-clock seconds of one task | 900 | 1 to 86,400 |
| `tasks_per_day` | tasks the agent creates in one UTC day | 1,000 | 1 to 1,000,000 |
| `repeat_calls` | identical calls with identical results | 3 | 2 to 100 |
| `idle_calls` | calls in a row with no new result | 8 | 2 to 1,000 |
| `tool_errors` | failed or refused calls in a row | 3 | 1 to 100 |

`tasks_per_day` is checked and kept for the scheduler, which counts tasks;
the guard counts within one task. Time is read from the clock the guard is
given, a monotonic one by default, from when the guard is made. A clock
that goes back gives no time back, and one that fails or gives no finite
number reads as no time left.

## Counting

Ahead of each model request the loop asks `before_request`. It reserves one
step, `max_tokens` plus the request's bytes / 2 tokens, and the time. When
any of them would pass its ceiling the request is not sent. Under a guard
each request asks Ollama for at most 8,192 output tokens (`num_predict`),
and that is the `max_tokens` reserved.

The whole exchange with the engine (the connection, the status line and
headers, the body) runs in a worker thread, and the loop waits at most the
guard's time left for it, reading the guard's clock every 0.05 s. When the time
runs out first, the loop shuts the exchange's socket down where it can reach it,
abandons the worker, runs nothing of the reply and
raises the `seconds` trip. This holds however the engine is slow: headers
sent a byte at a time, `100 Continue` replies with no end, a chunk-size
line or a body that trickles, or nothing at all. The deadline holds to
within one poll (0.05 s): a reply that completes in that last poll is
used. The loop never closes the response itself, since closing waits for a
read the worker is blocked in; the worker closes it when it ends, so the
deadline does not depend on reaching the socket. Any way out of the wait
other than the worker's end (the trip, a guard that fails, an interrupt)
stops and abandons the worker the same way. A clock that does not move
cannot hold the loop either: the wait also ends one poll past the time the
request was allowed, measured on the machine's monotonic clock, with the
trip `fault`.

An abandoned worker is not stopped: it ends when its read ends. The body is
read one read of the socket at a time, at most 32 MiB in all, and each read
is bounded by the time left at that read, at least 1 ms, set on the socket
where the worker can reach it. Reads of the status line and headers are
bounded by the timeout the request was sent with, min(300, seconds left),
each read on its own: an engine that keeps sending header bytes keeps its
abandoned worker, a thread and a socket, alive for as long as it does.
Each worker holds a slot from before it starts until it ends, in flight or
abandoned: at most 8 with one engine and 32 in the process. The check and
the slot are taken together under one lock, so concurrent loops cannot
pass the caps. While an engine's 8 slots are held, no guarded request to
that engine is started and the loop raises the trip `fault`; other engines
are not held by it. The 32 in the process are the last bound on threads:
past them no guarded request is started at all. A worker that cannot start
is the trip `fault` too. The setting of the socket's timeout only shortens
how long an abandoned worker lives: the loop's deadline does not depend on
it. The kernel's lock files pin urllib3 2.8.0, whose raw stream reads one
socket read at a time; with a stream that cannot, the worker reads the
response's own 64 KiB chunks, and the deadline still holds.

A guarded request asks for no compression (`Accept-Encoding: identity`),
since the worker reads the body as it arrives and does not decode it. A
reply over 32 MiB, or one that does not read as JSON, is a failed request.
A request that fails for any reason (an error status, no connection, a
timeout, a reply that does not read) when no time is left is the `seconds`
trip too; with time left it gives the empty answer it gives with no guard.
A worker's result reaches only the request it was started for.

After the reply, `after_reply` settles the tokens in two halves. The prompt
is Ollama's `prompt_eval_count`, or the prompt's share of the reservation
(the request's bytes / 2) when Ollama leaves it out, as it can for a prompt
it holds in its cache. The output is `eval_count`, or `max_tokens` when it
is left out. The step is never charged less than the request's and the
reply's bytes / 8, so an engine that reports 0 and 0 is still charged for
what was sent and what came back. A request that fails is charged its
reservation. A reservation not settled is charged in full at the next
request. A reply that takes the tokens past `task_tokens` runs none of its
calls.

The guard's clock bounds the engine, not the application's tools: the
dispatcher runs the calls of a round in the application's own code, and a
tool that never returns holds the loop. The time is checked again ahead of
the next request and the next round.

## The circuit breaker

Each call has a fingerprint: SHA-256 of the tool name as JSON text, NUL, and
the arguments as canonical JSON, keys sorted and no spaces, so key order and
spacing do not change it. Arguments given as text are read as JSON first,
and hashed as text when they do not read. Each result has a digest:
SHA-256 of its canonical JSON, or of its text. The guard keeps the set of
(fingerprint, result digest) pairs it has seen, at most 4,096 pairs, the
oldest dropped first, and counts the calls since the last new pair.

The rules are checked ahead of each round of calls, for each call of it in
order:

1. **Repeat.** A call has been dispatched `repeat_calls` times, each time
   with the same result as the time before: the next one is held. The count
   is over the whole task, not only calls next to each other: three reads
   of one unchanged file anywhere in a task hold the fourth. A changed
   result starts the count again, so a poll whose answer changes never
   trips this rule. An agent that reads the same thing more often for good
   reason needs a higher `repeat_calls` in its manifest.
2. **No progress.** The last `idle_calls` calls gave only pairs already
   seen: the next call is held. This catches a cycle such as A, B, A, B of
   any length up to `idle_calls`, in any order, as long as its pairs are
   among the 4,096 kept. Within one reply a call seen before counts as
   giving its last result again, so a reply that calls `idle_calls` + 1
   tools it has called before is held whole, even when their results would
   have changed: an agent that polls many sources in one reply needs a
   higher `idle_calls`.
3. **Errors.** `tool_errors` calls in a row failed: a result that is a JSON
   object whose `"error"` member is `true`, a call the dispatcher returned
   no result for, a call refused by the argument check, or a call to a tool
   the caller did not declare. Only `"error": true` marks a result: an
   `"error"` member holding text, or a result that reads `Error: ...`, is
   not a failure. The next request or round is held, so one reply with
   `tool_errors` refused calls trips before the model has a repair round.
   A result that is not an error ends the run.
4. **Ceilings.** `task_steps`, `task_tool_calls`, `task_tokens` and
   `task_seconds`, each checked ahead of the unit it counts.

A round of calls runs whole or not at all: when any call of a reply is
held, none of that reply's calls is dispatched, as with a refused argument
(`AGENT_RUNTIME.md`, "Checked arguments"). The results of a round are not
known until it has run, so each call is checked as if the calls ahead of it
in the same reply had run and given the result last seen for their
fingerprint: identical calls in one reply count as identical results, and
a call ahead of it that was seen before, or that is repeated in the reply,
counts as a call with no new result. One reply of 16 identical calls holds
at the fourth with `repeat_calls` 3 and runs none; one of 3 runs. A round with more calls than
`task_tool_calls` has left runs none. Whether a call
fails is known only from its result, so a round of different calls that all
fail runs whole, and the round or request after it is held.

Values are read with a stack of the guard's own, never by recursion, and at
most 4 MiB of one value's canonical JSON, and at most 100,000 values in its
arrays and objects, are hashed: the rest is not read, so values that agree
that far share a digest. A value that is not plain JSON (a type JSON does
not have, a subclass of a JSON type, a key that is not text, an integer too
long to print) is hashed as a fixed marker, so such values look alike. Any
value at all gives a digest; none raises. The loop gives the guard each
result as it has already read it, so a result is parsed once; a large
result of many small values costs the memory of its parse, and the guard
stops reading it at 100,000 values.

## A trip

A trip is a `Trip` of four fields: `reason`, `limit`, `count` and `value`.

| Reason | Limit | Count |
|--------|-------|-------|
| `repeat` | `repeat_calls` | identical calls with the same result |
| `no_progress` | `idle_calls` | calls in a row with no new pair |
| `errors` | `tool_errors` | failures in a row |
| `steps` | `task_steps` | the requests counted with the held one |
| `tool_calls` | `task_tool_calls` | the calls dispatched and the held round's calls through the first one past the ceiling |
| `tokens` | `task_tokens` | the tokens counted with the held reservation |
| `seconds` | `task_seconds` | whole seconds gone |
| `fault` | `-` | 0 |

`value` is the limit, and 0 for `fault`. All four are fixed words and whole
numbers: never a tool name, an argument, a result or text from the model. A
guard that has tripped stays tripped: every later question gets the same
trip, and nothing more is counted or spent.

`fault` is a guard that failed: one of its methods raised, or answered what
a guard does not answer. The loop stops on it as on any trip and never goes
on unguarded. `chat_with_tools` takes as a guard only an object with each
method the loop calls (`before_request`, `time_left`, `after_reply`,
`before_round`, `after_result` and `error`): anything else, a mapping of
limits included, raises `ValueError` ahead of any request.

On a trip the loop sends no further request and dispatches nothing more,
and raises `RunawayTripped`, a `RuntimeError` whose message is the reason
word alone. Its `reason`, `limit`, `count` and `value` are the trip's, and
its `tool_calls` is the history of the calls that ran, as the loop returns
it. The class is one class under both names the kernel's modules load
under, and reports the module `core.kernel.inference.runaway`.
`InferenceEngineManager.chat_with_tools` logs the warning
`Runaway guard tripped: reason=<word> limit=<name> count=<n> value=<n>`,
records one `runaway_tripped` entry through its audit hook (`AUDIT_LOG.md`,
"Tool call entries") and passes the exception on as it is. The entry is one
for each trip: the guard is marked once it is recorded, and a call made
again with a tripped guard raises again and writes no further entry.
Inside a task the scheduler runs, the entry's resource is the task's id
and the scheduler holds the task (Tasks the scheduler runs). In a task of
a registered agent the trip also pauses the agent, until a person releases
it (The pause and the release, below).

## Tasks the scheduler runs

`TaskScheduler.execute_task` runs a task's handler in a task scope, a
context variable (`runaway.TASK_SCOPE`) set before the handler and reset
after it, also when it raises. The scope follows the handler through its
awaits and into work started with a copy of its context, and it is lost
in a thread started without one (Threads, below); two tasks running at
once each have their own. It holds the task's id and a `Guard` made from the task limits of the task's
agent. Inside the scope, `InferenceEngineManager.chat_with_tools` and
`OllamaInterface.chat_with_tools` called with no guard use the task's; a
guard passed to them wins, and the task's own guard then counts nothing
for that call. Outside any task scope nothing changes.

The limits come from the kernel's limits hook. For a registered agent they
are `agent_manifest.task_limits`: the values its manifest signs over the
kernel defaults. A version 1 manifest, an agent with no manifest, an id no
agent has, and a manifest that does not check get the kernel defaults:
such an agent acts only while `NGARI_ALLOW_UNSPONSORED_AGENTS=1` or monitor
mode lets it, and no agent is ever unlimited. A suspension, a manifest the
check cannot read, an error in the check, and limits that are not task
limits refuse the task as a run its agent may not do, before its handler
runs (`AUDIT_LOG.md`). A scheduler built alone, with no hook, gives every
task the kernel defaults. The owner's `sovereign/limits.json` is not read
yet.

### Counters

The task record keeps the guard's counters in `counters`: `steps`,
`tool_calls`, `tokens` and `seconds`. They are saved in `tasks.json` with
the scheduler's atomic write (a synced temporary file renamed over the old
one, then the directory synced) when the task starts, before each model
request and each round of tool calls the guard allows, and when the
handler ends. Each is saved after the guard has counted what it allows, so
a request is counted in full before it is sent: its step, its whole token
reservation and its timeout. A crash in a request counts too much, never
too little. Two things are counted only at the next save, and are lost when
the process dies first: the time the application's tools take after the
round is saved, and prompt tokens an engine reports past the request's
reservation. A request killed in flight costs its timeout, at most 300 s, so three kills
use up the default 900 s. Seconds are the seconds used, measured on the
monotonic clock and settled into the task at each save, never a wall-clock
time, so a restart does not reset them. A save that fails trips the guard
as `fault`, and the request or round does not go ahead.

The breaker's window (the pairs seen, the repeat and idle runs, the errors
in a row) stays in memory: a restart does not resume a loop. Each save
rewrites `tasks.json` whole, as every change to a task does: a task costs
at most two saves a step, one before its request and one before its round.

A task run again after a restart takes up its counters. `Guard.restore`
takes each counter as the larger of its own and the snapshot's, so a
restored guard never has more budget than the saved one, and refuses
anything that is not the four counters, each a whole number of zero or
more (`seconds` may be a fraction). A task whose `counters` do not read is
held with the reason `counters`, its handler not run and the field kept as
it was found; it is never run with fresh counters.

### Threads

A context variable reaches only code that runs in a copy of the context
that set it. Work a handler hands on keeps or loses the task's guard as
follows; where it is lost, `chat_with_tools` runs with no guard, bounded by
`max_iterations` and `max_tool_calls` only, and its requests count nothing
against the task.

| How the handler hands on fn | The guard |
|-----------------------------|-----------|
| `asyncio.to_thread(fn)` | kept |
| `asyncio.create_task(coroutine)` | kept |
| `contextvars.copy_context().run(fn)` | kept |
| `runaway.in_task_context(fn) in a thread` | kept |
| `runaway.in_task_context(fn) in a ThreadPoolExecutor` | kept |
| `loop.run_in_executor(None, runaway.in_task_context(fn))` | kept |
| `threading.Thread(target=fn)` | lost |
| `ThreadPoolExecutor.submit(fn)` | lost |
| `loop.run_in_executor(None, fn)` | lost |
| `contextvars.Context().run(fn)` | lost |

`runaway.in_task_context(fn)` returns a callable that runs fn in a copy of
the context it was made in, a new copy for each call, so it can be handed
to a thread or a pool and run in several threads at once. Every copy has
the task's one guard, so the requests they make go one at a time, as
above. The kernel does not find a thread started the other way: the guard
is lost there, and this is listed in `KNOWN_LIMITATIONS.md`. A coroutine
started with `asyncio.create_task` and left running after the handler
returns, and an `in_task_context` callable run after it, keep the task's
guard and scope and the agent the call acts as: a trip in them after the
task has ended is recorded by the manager and holds nothing. It pauses the
agent all the same, with a pause record that names the ended task, and no
held task is there to release: a person lifts the pause with `agents
release TRIP --end`.

### One run at a time

A task runs once at a time. `process_queue` runs pending tasks only, and
claims each just before it runs it, so two runs of the queue at once run
each task once. `execute_task` runs a pending task, or a task left
`running` by a stop when the application asks for it directly; a task
that is completed, error or held returns `None` untouched. A second run
of a task while one is executing, from a second call, a `gather` or a
handler that runs its own task again, is refused with `KernelRefusal`
(`already running`), recorded as `agent_denied` with resource `run` under
the task's agent, with its sponsor facts and against its own budget of
refusals a minute, whoever made the second call: a caller that runs
another agent's task twice spends that agent's budget. The task is not
touched. A run stopped by a cancellation or an interrupt with no trip
leaves the task `running`, with its counters saved: `process_queue` never
picks it up again, and only a direct `execute_task` runs it. A status is
never written over `held` while a run starts or ends.

### Held

A guard that trips, or `RunawayTripped` raised by the handler, holds the
task: its status is `held`, its `held` field keeps the trip's `reason`,
`limit`, `count` and `value`, fixed words and whole numbers only, and it is
saved. It is not marked failed and is not retried: `process_queue` runs
pending tasks only, and `execute_task` returns at once for a held task, so
a held task is never run again, after a restart too. A trip the handler
catches still holds the task, also when the handler then ends by a
cancellation or another exception that is not an `Exception`; a hold set
while the handler ran is never overwritten. A task file entry whose status
is not one of `pending`, `running`, `completed`, `error`, `held` and
`ended` is
held at the start with the reason `status`, and never run. `RunawayTripped` is recognised as this
package's class, or a class of that name from either name of the runaway
module that has a `reason`. The state change is recorded as
`task_state_changed` to `held`, and the trip once, by the manager, as
`runaway_tripped` with the task's id. The trip pauses the task's agent,
and only a person's release puts the task back to pending or ends it (The
pause and the release, below); `ended` is final, and an ended task is never
run.

A task file entry whose `delegated_by` lists more than 4 agents, which
`create_task` never writes, or is not a list of agent ids, is held with the
reason `delegation`, and never run: at the start, and again at its run for a
task that was already held by a trip and that a release put back to pending,
or that was changed in memory; the other tasks keep their counters and holds,
and the day's counts. A task that is `completed`, `error` or `ended` is left
as it was filed: it never runs again, so the start does not hold it. A task
held with the reason `counters`, `status` or `delegation` has no trip id and
no pause record, and its `held` field has `since`, the UTC time the hold was
set. A hold the start sets is saved at once, so it is on disk and not only in
memory, and recorded as `task_state_changed` from the status the task had (or
`(not a status)`), under the kernel as the actor. The entry is written once,
right after the save is tried, whether or not the save worked: the hold
governs the process from the moment it is set, and a later save does not
record it again. A save or an entry that fails is logged by its type and the
start goes on. With `tasks.json` unwritable, each start records the hold it
sets at load again, while `agents trips`, which reads the file, does not show
it. The scheduler's release pass does not read a release for such a task, and
`agents release` has no trip to name for it: it is ended with `agents
end-held`, never resumed (Ending a hold with no trip, below).

### Tasks an agent creates

`create_task` refuses, with `KernelRefusal`, a task that would be delegated
by more than 4 agents (`delegation too deep`), the agent that creates it
included: A tasking B tasking A ends there. It refuses a task past the
creating agent's `tasks_per_day` in this UTC day (`tasks per day`). Both
are refused before the approval check and before anything is saved, and
recorded as `agent_denied` with resource `task` (`AUDIT_LOG.md`). The task
record keeps the creating agent's id in `created_by`. The count is kept in
memory and seeded at the start from the tasks on disk created in the
current day, so a restart keeps it; a task is not counted when its creation
time is not a time with a zone (`YYYY-MM-DDTHH:MM:SS`, a fraction of 3 or 6
digits or none, then `Z` or an offset such as `+00:00`), is more than a day
ahead of the clock, or has no UTC day. A task created with no
agent named is not counted, a handler's included: `create_task` without
`by` inside a handler is not capped. The creating agent is the one `by`
names, which the kernel does not verify: code in the same process can
name another agent and use up its count. The day goes forward with the
clock and never back: a clock set back counts in the latest day seen, and
a clock that jumps forward starts a new day's count early. `tasks.json` is
not keyed: whoever can write it can change the counters, the count and a
held status, and a `tasks.json` that does not read is set aside, which
drops every task's counters and hold and the day's counts
(`KNOWN_LIMITATIONS.md`).

### A small application

The kernel stores tasks and runs none, and `NSBOSKernel().start()` registers
no agent: only `python -m core.kernel` registers the six core agents. An
application that runs the tool loop registers its agent, supplies the
dispatcher and a handler, and runs the queue. This one is the shape of step 7
of `scripts/walkthrough.py` (`runaway`), against an engine on
`127.0.0.1:11434` that holds the model. Sponsor the agent first
(`AGENT_IDENTITY.md`, Commands), with a `--task-steps` ceiling and
`--task-for` naming itself, as use case 15 of `PILOT_CHECKLIST.md` does.
Save the script at the repository root, or install the kernel wheel, so that
`core.kernel` imports. `NSBOSKernel()` does not take `kernel.lock`, which only
`python -m core.kernel` takes, so stop a kernel that runs on the same data
directory first:

```python
import asyncio

from core.kernel import NSBOSKernel
from core.kernel.inference import set_tool_dispatcher

WEATHER = {
    "type": "function",
    "function": {
        "name": "get_weather",
        "parameters": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
    },
}

kernel = NSBOSKernel()
kernel.start()
engineer = kernel.register_agent("Engineer", "system")
manager = kernel.inference_manager()
set_tool_dispatcher(lambda calls: [{"role": "tool", "content": "{}"}] * len(calls))


def work(payload):
    return manager.chat_with_tools(
        "llama3.1:8b", [{"role": "user", "content": "Weather in each city."}],
        [WEATHER], max_iterations=1000,
    )


scheduler = kernel.agent_runtime.scheduler
scheduler.register_handler("work", work)
kernel.create_task(engineer, "work", {}, by=engineer)
asyncio.run(scheduler.process_queue())
kernel.stop()
```

The loop's `max_tool_calls` is 16 and its `max_iterations` is 4 unless
given, which is why the example passes 1000 for the second. A reply that
asks for more calls once 16 have been dispatched or refused ends the loop
with `[_tool_calls_exceeded]` added to its content and no trip, so a loop of
one call a round meets that cap first unless the agent is sponsored with a
`--task-steps` ceiling below 16. With no dispatcher set, and no
`core/tools/dispatch.py` the loop accepts, the loop returns after its first
round with the history so far and raises no trip;
`core.kernel.inference.get_tool_dispatcher()` tells which dispatcher is set.
A dispatcher that raises ends the loop with `[_tool_dispatch_failed]` added
to its content, with the history of the earlier rounds and no trip. `python
-m core.kernel` registers an `Engineer` of type `system` itself, the name
the example registers.

A dispatcher that runs real tools calls `kernel.permit_tool(tool, by=agent)`
before each one, so that the agent's manifest holds it to the tools it lists
(`KNOWN_LIMITATIONS.md`, A tool is checked only when the application asks).
The dispatcher is shared by both ways the module can be imported
(`core.kernel.inference` and the `inference` the kernel loads), so the one
set here is the one the manager reads. The guard takes the task's limits
from the scope the scheduler sets. When the engine keeps answering with a
call for a new city, the loop stops at the `task_steps` ceiling, the agent
is paused and `agents trips` lists the trip.

## The pause and the release

A looping agent is likely to loop again on its next task, so a trip in a
task of a registered agent pauses the agent, and hands the decision to a
person. It limits what the agent can cost while it waits; it does not tell
whether the agent was wrong.

### A trip

Before the `runaway_tripped` entry is written, the kernel files the pause
record `sovereign/agents/paused/<agent>.json`: owner only (0600), in an
owner-only directory (0700), written to a temporary file, synced, linked
into place and the directory synced, as a suspension record is. It holds
fixed fields only: `version`, `trip` (a random id of 16 hex digits),
`agent`, `task` (the task's id), `reason`, `limit`, `count`, `value`,
`source` (where the limit came from: `manifest`, `default` or `extended`)
and `paused_at`, and never a tool name, an argument, a result or text. The
entry then carries `trip` and `agent` too (`AUDIT_LOG.md`, Runaway release
entries), the task's `held` field keeps `trip`, and the kernel logs the
warning `Runaway trip <id>: agent <name> is paused (reason=<word>
limit=<name>); a person releases it with ``agents release```. A trip the
manager did not record (the handler's own guard, or a manager built
without the kernel's audit hook) pauses the agent when the scheduler holds
the task, and is recorded there, file first.

A pause record is put in place, and a released one removed, under the
lock `agents/paused/.lock` (0600), which the kernel never waits for longer
than 2 seconds: it is polled without blocking, the file is opened with no
link followed, no FIFO waited on and no inheritance across an exec (a fork
shares the lock until the child closes it or execs), and a lock file that
is not a regular file, or cannot be opened, is passed over. When the lock
cannot be had the kernel files the record without it, so a trip always
pauses its agent; a release removing a record at that moment can then, in
a narrow window, remove the new one, and `posture` shows that trip as one
with no pause record. `agents release` that cannot have the lock within
the 2 seconds leaves the pause record in place, which pauses nothing once
the release is filed, says so and exits 1.

There is one open trip per agent. A trip while an agent is paused writes no
second record and no second entry; the task it held keeps the open trip's
id, and the release of that trip releases it too; a raise given with
`--extend` goes only to the task the pause record names, so another task
held under the trip resumes without it, and one that passed a ceiling
trips again and needs a release of its own. A trip in a task of no
registered agent holds the task and pauses nothing: there is no agent to
pause. An agent whose name cannot be a file name cannot be paused, and its
trip is recorded with neither detail.

`check_agent` treats a pause record as it treats a suspension: any file
under the agent's name pauses it, one that does not read included, and the
check refuses with the reason `paused` in every mode: with enforcement on,
in monitor mode, and with `NGARI_ALLOW_UNSPONSORED_AGENTS=1`. A suspension
is checked first. A pause record that cannot be looked at refuses as a check
that could not run (`AGENT_IDENTITY.md`). The agent's calls with `by` are
refused `paused`. A model request made in one of its tasks through a manager
from `NSBOSKernel.inference_manager()` is refused before any engine is
asked, so it spends nothing: `generate`, `chat` and `chat_with_tools` raise
`PermissionDeniedError`, which reads as a refusal, not as an engine that is
down. Its queued tasks are not run and stay `pending` (`AgentPaused`, which
the scheduler recognises by its `agent_paused` attribute), and other agents'
tasks run on. A queued task that a paused agent delegated waits the same way
and runs once the trip is released; one whose delegator is suspended or
unknown, or whose state cannot be told, is refused as a run its agent may
not do and ends as `error`. A task of the agent that is running when the
pause comes ends as `error` at its next model request: the pause is asked
before every request a tool loop makes, and again between a reply and the
round it asks for, so a loop already running stops at its next round, none
of that round's tools run, and nothing is sent to the engine for it. It
raises the same refusal as a call refused at entry. A suspended agent's
requests are refused the same way, at entry and between rounds, with the
reason `suspended` (`AGENT_IDENTITY.md`, Suspension). So are those of a task
another agent delegated, with the reason `delegator suspended` or `delegator
paused` when that agent is suspended or paused, `delegator unknown` when it
is not registered (in monitor mode this one is recorded and let through) and
`check failed` when its state cannot be told. The refusal names the
delegator and the way back: `agents resume` for a suspension, `agents
release` for a pause. Each of these refusals is recorded as `agent_denied`
under the agent with its reason (resource `act` or `run`) and the agent's
own sponsor facts, the first time, and the repeats are folded into the
kernel's count of refusals, one entry with `counted` and `count` at most
once a minute for each resource, as other refusals of an agent that may not
act are: a thousand refused calls give one entry, then one count a minute.

A crash after the record is filed and before the entry is written leaves
the agent paused with no entry. `agents trips` lists it, `posture` names it
(`with no runaway_tripped entry`), and it is released as any other trip;
nothing writes the missing entry later.

### What a person sees

`ns-bos agents trips` lists each open trip, one line each: the trip id, the
agent, the task, the reason, the limit with its count and value, the limit's
source and how long ago it paused. It exits 1 while any trip is open and 0
with none, so a script can poll it; a machine with no network has no other
way to call a person. A pause record that does not read is listed as one
that cannot be released by command. Each task that `tasks.json` holds with no
trip id is listed too: one held for `counters`, `status` or `delegation`, and
one held for a trip reason whose trip id was never filed (its agent's pause
record could not be read or filed), and one held under a trip text that is not
a trip id in the form the kernel makes (16 hex digits), which is treated as no
trip. The line gives the task, its agent, the reason (`(not a reason)` unless
it is a trip reason, `counters`, `status` or `delegation`), how long ago the
hold was set (`time not recorded` for a hold with no `since`, `time does not
read` for a `since` that is not a time) and the command that ends it, as in `task ID  agent NAME  held
(delegation) 2h 5m ago, no trip id: end it with `agents end-held ID``. The
task id is shown only in the form `create_task` makes it, and the agent only
when it is a name; otherwise `(not a name)`, and a task whose id is not a name
cannot be ended by command. Such a hold counts as open, unless its end is
filed: that line says `its end is filed; the scheduler ends it at its next
pass` and does not count. A filed end that does not read, names another
task, or carries another reason or time than the hold is listed as open, with
`its end record does not match the hold: remove it`: the scheduler never
applies it. A task whose status is `held` and whose `held` is not an object
is listed as `held, its hold does not read, no trip id: it cannot be ended by
command`, with no path and no text from the file, and counts as open; the
scheduler skips it. It is cleared with the kernel stopped, by editing
`tasks.json`: remove the task, or set its `status` to `ended`. A `tasks.json` that is encrypted, cannot be read, is
over 16 MiB or does not parse is not searched for these, and the command says
so in a line after its verdict. The console's overview and
approvals views list the open trips, read only; it releases none. A pause
directory that cannot be listed exits 1 with `a pause record cannot be
read`, and an error the command does not name exits 2 with one fixed line
and no traceback. The posture check `runaway_trips` fails while a trip is
open and for a trip whose pause record is gone with neither a release entry
nor a release record that reads as the release of that trip of that agent,
with an outcome; an empty or forged file there does not count. A trip with
such a record whose entry could not be written passes, named in the reason
(`POSTURE.md`); `agents list` shows a paused agent as `PAUSED`; and the AI
bill of materials gives each agent a `paused` field, the trip's reason word
or null (`AIBOM.md`). Nothing is sent off the machine.

### The release

`ns-bos agents release TRIP (--resume [--extend LIMIT N] | --end)
[--pin-file FILE] [--final-try-ok]`, signed with an operator's card as
`agents suspend` and `agents resume` are. The card's tries are read before
the PIN is asked for: a blocked card is refused (`locked`), and a card on
its last tries is refused (`final try`) unless `--final-try-ok` is given;
`agents suspend` does not read them.

| Command | Role | What it does |
|---------|------|--------------|
| `--resume` | `sponsor` (when roles are set) | the held task returns to `pending` with its counters; the breaker's window starts empty, as at every run |
| `--resume --extend LIMIT N` | `sponsor` | the same, with the ceiling LIMIT raised by N for this task once |
| `--end` | any named operator | the held task is `ended`; where no task is held under the trip (a crash after the pause record was filed and before the task was saved held), nothing ends and only the pause is lifted, as the command's output says |

Either lifts the pause: the release is filed as
`sovereign/agents/paused/released/<trip>.json` (0600, linked into place
once, so a trip is released once), and from then on the trip pauses nothing;
the pause record is then removed. An error after the release is filed exits
1 and says so, in fixed words: when the audit entry cannot be written it
says `trip X is released, but the audit entry could not be written. Fix the
audit log.`, and the other two failures say that the release record is filed
and the trip pauses nothing, then what failed. The scheduler reads the
release at its next pass (`process_queue`, or `execute_task`), puts the task
back to `pending` or ends it, saves, and records `task_state_changed`. The
release works from the pause record alone: an agent whose task is gone, or
whose task file was set aside, is released all the same. The command records
`runaway_released`, and each refusal as `runaway_release_refused` with a
fixed reason, which `AUDIT_LOG.md` (Runaway release entries) lists with the
card's reasons. `--extend` given with `--end`, or one that is not a limit
and a whole number, is refused with a message and writes no refusal entry.

A ceiling trip (`steps`, `tool_calls`, `tokens`, `seconds`) is resumed only
with `--extend` of that ceiling: without it the task would trip again at
once. N is at most the ceiling's own value, so a raise at most doubles it,
and at most the most its range allows. The raise is kept in the task's
`extended` field and added to the limit each time the scheduler makes the
task's guard; a ceiling is raised once for a task, and a second
`--extend` of it is refused (`extended`). A breaker trip (`repeat`,
`no_progress`, `errors`) and `fault` resume without `--extend`, and
refuse one.

Releases are bounded, as approvals that come too often get rubber-stamped:

- One operator makes at most 5 releases in an hour, counted from the audit
  log's `runaway_released` entries; the sixth is refused (`rate`) once the
  card names its operator, before the PIN is used.
- The operator types the agent's name at the terminal before the PIN, as
  number matching has a person read a code: a name that is not the paused
  agent's is refused (`name`), and with no terminal the release is refused
  (`no terminal`); the name is never read from a file.
- The third trip of one agent in 24 hours, counted from the audit log's
  `runaway_tripped` entries, can be ended only: resume and extend are
  refused (`third trip`). The rule blocks a resume only: once the task is
  ended the pause is lifted, and the agent's other queued tasks run under
  the same limits, as the command's output says. Sponsoring the agent
  again with new limits, or suspending it, is the operator's to do.

The counts read the audit log line by line, opened with no link followed
and no FIFO waited on. The log's size is taken under its shared lock,
waited for 2 seconds at most, and the lock is let go before the read: the
log is read up to that size without holding appends back, and what is
appended meanwhile is counted the next time. A last line with no newline
and a line over 64 KiB are not read, and only lines that name one of the
two actions are parsed, so memory stays bounded whatever the log's size;
the whole log is read. The releases and raises are counted from the
release records on disk as well, each trip once, so a release whose
`runaway_released` entry could not be written still counts. They are read
once for a release, the newest 5,000 by the time each file was written; a
record whose own time does not read is counted at its file's time, so a
damaged one ages out of the hour. The counts
are read before the name prompt and again after it, right before the
card, so a release made meanwhile counts; two releases signed at the same
moment by one operator can still both pass the fifth.

### Ending a hold with no trip

A task held with no trip id has no trip to release, so `agents release`
cannot name it. `ns-bos agents end-held TASK [--pin-file FILE]
[--final-try-ok]` ends it, signed with an operator's card, and only ends it:
it is never resumed. Its status may not be what it was and its handler may
have run part way, so running it again could repeat what it did; a task with
counters has made a model request, and restoring counters at their limits
would trip it at once, pause its agent and write a `runaway_tripped` entry
for a hold that was no trip; and a task whose delegators do not read has no
delegator list to narrow what it may ask for. The application creates new
work as a new task, which has a fresh budget and counts toward `tasks_per_day`.
A task held for a trip reason with no trip id is ended the same way, and
keeps `held` with its reason.

The command refuses, and records `held_task_end_refused` with a fixed reason
and the task id, when the task id is not in the form `create_task` makes it
(no entry), the task is unknown, not held, held under a trip id (release it
with `agents release TRIP --resume` or `--end`), already has an end filed
(`filed`), has a file at its end record that does not read or does not name
its task and its hold's reason and time (`filed, does not match`: remove the
file, then end it), or `tasks.json` is encrypted, over 16 MiB, does not read,
or holds the task as held with a `held` that is no object (`unreadable`). The
first 8 characters of the task id are typed at the terminal before the PIN
(`typed`, `no terminal`; never read from a file), and the card's tries are
read before the PIN as for a release (`locked`, `final try`, unless
`--final-try-ok`). The hold is read three times: to refuse, after the prompt,
and after the card signs; a hold that changed while the card signed files
nothing. Any named operator may end one, as `release --end` and `agents
suspend` allow, and an end is not counted in the 5 releases an hour: it lets
nothing run.

The end is filed as `sovereign/agents/ended/<task>.json` (0600 in a 0700
directory, linked into place once) with the task, its agent, the hold's
`reason` and `since`, the operator, the time and the card's signature, and
recorded as `held_task_ended` (`AUDIT_LOG.md`). An error after it is filed,
the audit entry that could not be written included, exits 1 and says the end
is filed. The scheduler reads the record at its next pass (`process_queue`,
or `execute_task`) through its own hook, which asks only about a task held
with no trip and never sets a task to pending. The task is ended only while
it is still held with no trip, and its `reason` and `since` match the
record: a hold set again, or by another reason, is not the one the person
ended. A trip text that is not a trip id in the form the kernel makes is no
trip: the scheduler only ever ends that task, and never reads a release for
it. The task is then saved as `ended` with `completed_at`, keeps `held`, and is
recorded as `task_state_changed` from `held` to `ended`; a record that does
not read leaves the task held. The scheduler and `agents trips` read the
record with one check. An end is applied once, and an ended task stays
ended after a restart.

### Its limits

The pause record, the release record and `tasks.json` are files that are
not keyed. Whoever can write the agents directory can lift a pause by
removing the record, release a trip with no card by filing a release
record, set a held task pending or reset its counters; `posture` shows a
trip whose record is gone with neither a release entry nor a release
record that reads as one (`KNOWN_LIMITATIONS.md`).
A host process that calls an engine itself does not pass through the
kernel and is not stopped by a pause.

- The rate, third-trip and extend-once counts come from log lines and
  release records whose MACs are not checked: a line appended to the log
  by hand, keyless or not, is counted, and the counts can be raised by
  whoever can append to the log, or lowered by whoever can rewrite it
  (`audit verify` shows a rewrite).
- The name is read from the terminal device of standard input; a
  pseudo-terminal a program drives satisfies it, so the check asks for a
  person's attention and does not prove one.
- Whoever can write `agents/paused/` can pause any agent by filing a
  record, and a record planted ahead of a real trip makes that trip write
  no `runaway_tripped` entry, as the open trip's would be.
- A task of a paused agent that is already running goes on running its
  tools until its next model request, bounded by its task ceilings only.
- A manager call made outside a task the scheduler runs is not checked for
  a pause: only requests in a task are.
- An end record is trusted as a release record is: the scheduler checks its
  shape and that it names the hold the task has, and does not check the
  card's signature in it. Whoever can write `agents/ended/` can end a held
  task with no trip with no card.
- A `tasks.json` that is encrypted cannot be listed or ended by command.
- With no roles file any named operator can resume, as with `agents
  resume`.
- The hour and the 24 hours are counted on the wall clock: a clock set
  forward empties both windows.

Not built: an owner file of limits
and caps over manifests (`sovereign/limits.json`), and a channel that
pushes a trip to a person; the audit export can carry the entries off the
machine once it is set up (`AUDIT_EXPORT.md`).

## What it does not detect

- Varied arguments: a timestamp, a nonce, a page offset or reworded text
  makes each call new.
- Results that always differ: a tool that returns the time makes each pair
  new.
- Semantic repetition: the same work done again in other words.
- A cycle of more than 4,096 different pairs: the oldest are forgotten.
- Text with no tool calls: a model that only writes is bounded by the output
  tokens of each request and `task_tokens`.

The ceilings bound all of these: a looping agent spends at most its task
limits.
