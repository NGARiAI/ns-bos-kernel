# What the kernel accepts from agents and models

Agents hand the kernel names, tasks, results, messages and layouts, and a
model's replies can call tools. Both are untrusted: an agent can be wrong,
and a model can be steered by any document it reads. This page lists what
the kernel takes, what it refuses, and what it changes on the way in, so an
application meets these as documented limits rather than surprises. The
sandbox that agent code runs in is `SANDBOX.md`.

## Agents, tasks and messages

`core/kernel/agent_runtime`; `NSBOSKernel.register_agent`, `create_task` and
`publish_event` pass through to it.

| What | Accepted | Otherwise |
|------|----------|-----------|
| An agent's name and type | Non-empty strings, at most 256 bytes each in UTF-8 | `TypeError` or `ValueError`, nothing saved |
| An agent's version, description and environment, together | At most 4 KiB of JSON, nested at most 64 deep | `ValueError`, nothing saved |
| A task's agent id and action | Non-empty strings, at most 256 bytes each in UTF-8 | `TypeError` or `ValueError`, nothing saved |
| A task's payload | At most 256 KiB of JSON, nested at most 64 deep | `ValueError`, nothing saved |
| A message, published on a topic | At most 256 KiB of JSON, nested at most 64 deep | `ValueError`, nothing written |
| A topic | A non-empty string with no `/` or NUL, at most 214 bytes in UTF-8 | `ValueError` |

A topic names the files its messages are kept in, and 214 bytes is the
longest whose files still fit a 255-byte file name, with state encryption on
or off. The length is checked to publish only: messages an earlier kernel
wrote on a longer topic are still read.

Each refusal comes before anything is saved or recorded in the audit chain,
so every agent and task on disk has its audit entry.

A task's result is stored as the task file can hold it: tuples become lists,
and values JSON cannot hold become their text. A result over 256 KiB, nested
more than 64 deep, or impossible to write at all (keys that are not strings,
a number too long) is stored as
`{"error": "the result could not be stored"}`. The task still completes, and
every other task can still be saved.

A task's status (`TaskStatus`) is `pending` until it runs, `running` while
its handler runs, then `completed`, `error` or `held`. A held task was
stopped by its runaway guard, or found with counters that do not read; its
`held` field gives the reason, and the scheduler never runs it again
until a person releases its trip, which puts it back to `pending` or sets
it `ended`, which is final (`RUNAWAY.md`, The pause and the release). A
task of an agent a trip paused is not run and stays `pending`. A task runs once at a time: a
second run while one is executing is refused (`already running`), and
`execute_task` runs only a pending task or one left running by a stop; a
task stopped by a cancellation stays `running`, and `process_queue` does
not run it again.
A status the scheduler does not set is held at the start (reason
`status`). A task file written before tasks
kept counters still loads: its tasks have no counters, no `held` and no
`created_by` until they run or are created again.

Each subscriber to a topic gets its own copy of a message, as it was stored,
so one subscriber cannot change what the next receives. A callback that
subscribes while a message is being delivered gets the next message, not
that one.

Names, actions, topics and error text an agent supplies are written to the
kernel's log as their `repr`, cut to 200 characters (500 for an error), so a
newline in them cannot start a line that reads as the kernel's own.

## Tool calls from a model

`OllamaInterface.chat_with_tools` and `InferenceEngineManager.chat_with_tools`
run the loop: the model replies, its tool calls are dispatched, the results
go back, until it answers without one.

- Only calls to tools the caller declared reach the dispatcher, and only
  with arguments that fit the tool's declared parameters ("Checked
  arguments", below). A JSON object in a reply's text is read as a call
  only when it names a declared tool; any other is part of the answer.
- At most `max_tool_calls` calls are dispatched or refused in all, over
  every round: 16 by default. Calls past it are dropped in order, and a reply asking for
  more once none are left ends the loop, its content ending in
  `[_tool_calls_exceeded]`. `max_iterations` (4 by default) bounds the
  rounds the same way, ending in `[_iterations_exceeded]`.
- A reply or tool result the loop cannot read (nested too deep, a number
  too long) is kept as the text it was, and `tool_calls` that is not a
  list is no call; neither raises. A call whose name is not a string, or
  whose arguments do not read, is refused ("Checked arguments"). A request that fails in a later round returns the
  history of the calls that ran, so the caller always knows which tools
  have run.
- A dispatcher that raises, or returns anything but a list of messages,
  ends the loop with the history of the rounds before, its content ending
  in `[_tool_dispatch_failed]`. Which calls of that round ran is the
  dispatcher's to say.

Outside the tool loop, each engine's `generate`, `chat` and `list_models`
give the empty answer a failed call gives for a reply they cannot read,
nested too deep included. In a streamed reply, a line that is not a JSON
object is skipped, and the text before and after it is kept.

## Checked arguments

`core/kernel/inference/schema_check.py`. The tool loop checks a call's
arguments, ahead of running it, against the `parameters` its tool was
declared with. The check is pure Python from the standard library, and
takes this subset of JSON Schema:

| Keyword | Value |
|---------|-------|
| `type` | `object`, `array`, `string`, `integer`, `number`, `boolean` or `null`, or a list of them; every schema has one |
| `properties` | at most 256 names of 1 to 64 letters, digits or `_ . -`, starting with a letter, digit or `_`, each with a schema |
| `required` | names listed in `properties` |
| `additionalProperties` | `true` or `false`; `false` when absent |
| `enum` | 1 to 256 strings (at most 4,096 characters each), numbers, booleans or `null` |
| `minimum`, `maximum` | a finite number |
| `minLength`, `maxLength` | a count of characters |
| `minItems`, `maxItems` | a count of items |
| `items` | one schema for every item |

`description` and `title` are taken as text of at most 4,096 characters
and assert nothing. Any other keyword (`pattern`, `$ref`, `format`,
`const`, `oneOf` and the rest), or one for a type the schema does not
name, refuses the schema; it is never skipped. `chat_with_tools` raises
`ValueError` ahead of any request when a declared tool's `parameters` are
refused, have a top-level type other than `object`, or belong to a name
declared twice: the message names the tool, or `-` for a name a model
manifest could not list, and the reason `schema`. A tool declared with no
`parameters` takes no arguments.

`true` and `false` are not integers or numbers, and `1.0` is not an
integer. NaN and Infinity are refused (`finite`). Arguments nested more
than 32 deep (`depth`), of more than 10,000 values, or with more than
1,000,000 characters of strings and keys (`size`) are refused without
being compared with the schema. A schema nested more than 16 deep, or of
more than 1,000 schemas, is refused. Arguments given as text are read as
JSON first: a key that appears twice in any object of it is refused
(`duplicate_key`), and text that does not read is refused with `type`.

A refused call gets the tool message
`[_tool_call_refused] reason=<word> path="<pointer>"`. The reason is one
fixed word: `type`, `enum`, `required`, `additionalProperties`,
`minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `maxItems`,
`finite`, `depth`, `size`, `schema`, `undeclared` or `duplicate_key`. The
path is a JSON pointer made of the schema's property names, `""` for the
whole value: no key, text or position from the arguments is in it, so a
wrong item names its array and an extra key names its object. A call to a
tool the caller did not declare is refused with `undeclared`.

A reply with a refused call runs none of its calls. Each call that fits
gets `[_tool_call_not_run] reason=not_run`, and each refused one its
reason. The reply's `tool_calls` are not sent back to the engine; its
text is, as the model wrote it, so a call written in the text goes back
as text. Each tool message the loop writes carries a `tool_call_id`: the
call's own id when it is 1 to 64 letters, digits, `_` or `-` and no
earlier call of the loop had it, and a new one otherwise.

A reply whose calls all fit runs whole. The dispatcher gets a copy of
each call rebuilt as `id` and `function` with `name` and the `arguments`
object that was checked; nothing else in the reply reaches it, and what
the dispatcher does to its copy changes neither the next request nor the
history. The messages the dispatcher returns go to the engine as they
are.

A reply with a refused call is a refused round. The model has 2 repairs:
the third refused round in a row sends no further request and raises
`OutputCheckFailed`, a `RuntimeError` whose message is the reason word,
also held in its `reason`. Its `tool_calls` is the history of the calls
that ran, as the loop returns it. A round whose calls all fit starts the
count again. When `max_tool_calls` or `max_iterations` runs out while the
last round was refused, the loop raises `OutputCheckFailed` with the
reason `budget` in place of `[_tool_calls_exceeded]` or
`[_iterations_exceeded]`. A request that fails after a refused round
(an error status, no connection, a reply that does not read) raises
`OutputCheckFailed` with the last round's reason in place of the empty
answer a failed request gives otherwise.
`InferenceEngineManager.chat_with_tools` passes the exception on as it
is, never as "No available inference engine". The kernel loads its
modules under two names; `schema_check` is loaded once and shared under
both, so `core.kernel.inference.OutputCheckFailed` catches the exception
from `NSBOSKernel.inference_manager()` too. The class reports the module
`core.kernel.inference.schema_check` under any name. A copy of the
package loaded under another name, or from a file the kernel cannot
place, has a class of its own; the manager passes on a class named
`OutputCheckFailed` from either of the two module names as well. The
application that called the loop handles it. The kernel gives such a task
no held status of its own: the application marks the task.

Each refused call is logged as the warning
`Tool call refused: reason=<word> tool=<name> attempt=<n>` and, through
`InferenceEngineManager`, written to its audit hook as
`output_check_refused` (`AUDIT_LOG.md`, "Tool call entries"). The name is
shown only for a declared tool whose name a model manifest could list;
otherwise it is `-`.

The check is of shape only. Arguments that fit their schema can still hold
a wrong city, a wrong amount or an invented fact: the kernel does not tell
whether a value is true. It covers applications that call the kernel's
tool loop, which only the Ollama client has, and an agent that runs as a
host process and calls an engine itself does not pass through it
(`KNOWN_LIMITATIONS.md`).

## Runaway guard

`core/kernel/inference/runaway.py`. `chat_with_tools(..., guard=Guard(limits))`
holds one task's loop to its task limits: model requests, tool calls,
tokens and seconds, with a breaker that holds a call repeated with the same
result, a run of calls that give nothing new, and a run of failed or
refused calls (`RUNAWAY.md`). A request a ceiling would pass is not sent, a
held call runs none of its round, identical calls in one reply count as
identical results, and the loop raises `RunawayTripped`, a `RuntimeError`
whose message is the reason word, with the history of the calls that ran
in its `tool_calls`. Each refused call, an undeclared tool included, counts
as an error. With a guard each request asks for at most 8,192 output
tokens, and the exchange with the engine runs in a worker the loop waits
for at most the time left: an exchange still going when
`task_seconds` runs out is abandoned and the loop stops. The
application's tools are not bounded by the guard's clock. A guard that
fails stops the loop with the reason `fault`; an object without the
guard's methods is refused with `ValueError` ahead of any request.
`InferenceEngineManager.chat_with_tools` records each trip once as
`runaway_tripped` and passes it on as it is. A task the scheduler runs has
a guard of its own, made from its agent's task limits and kept in its
scope, a context variable set around the handler: a call with no guard
inside the handler takes it, a guard passed wins, and a trip holds the
task. Work the handler hands to a thread keeps the guard only when it
runs in a copy of the handler's context (`asyncio.to_thread`,
`runaway.in_task_context(fn)`); a plain `threading.Thread` or
`ThreadPoolExecutor.submit` loses it (`RUNAWAY.md`, Threads). Outside a task, with no guard, the loop is as above. The guard limits what a looping or wrong agent can cost; it does
not make a model right.

## Generative UI

`core/kernel/generative_ui`.

| What | Accepted | Otherwise |
|------|----------|-----------|
| A component type, in an imported layout | A lowercase letter, then lowercase letters, digits or `-` | Import returns `False` |
| A platform, for `generate_layout` | No `_` in it | `ValueError` |
| A layout id or user id | Its file name, `<id>.json`, at most 255 bytes, with no `/` or NUL | `ValueError`; import returns `False` |

A layout's id joins its context and platform with `_`, so a platform without
one gives every id a single reading. A component type becomes a class name
in the HTML; a layout built in code, or saved by an earlier kernel, with any
other type renders it as `unknown`. A new layout or behaviour record is kept in memory only once it
is saved.
