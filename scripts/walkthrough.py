"""Run the whole story of the kernel on this machine, one step after another.

    python scripts/walkthrough.py [--workdir DIR] [--require-card]
                                  [--require-bwrap] [--require-tpm]

Each step uses the kernel's own code and prints one numbered line, PASS, FAIL
or SKIP, with a reason:

     1  install a fresh store
     2  enrol an operator with a card
     3  sponsor agents with signed limits
     4  start the gateway against a fake engine
     5  run agent code in the sandbox through the gateway
     6  governance: a rate limit, a token budget, models the gateway refuses
     7  trip the runaway guard and release it with the card
     8  verify the audit log
     9  export the audit log to a local receiver and verify the export
    10  read the posture report
    11  run the pilot checklist's commands that can run offline

The store is a software TPM store when tpm2-tools can make one, else a file
store. The card is a SoftHSM token and the engine is a small server on
loopback that answers as Ollama does. Nothing here touches a hardware TPM,
a physical card or the network. A step that needs a tool this machine lacks
is SKIP, and a skip is a failure under --require-card, --require-bwrap and
--require-tpm, or with NGARI_REQUIRE_PKCS11_SIM, NGARI_REQUIRE_BWRAP and
NGARI_REQUIRE_TPM_SIM set to 1.

The exit status is 0 when no step fails and 1 when one does. The summary goes
to walkthrough.json in the work directory: step, status and reason, with no
key, PIN or password. NGARI_WALKTHROUGH_TIMEOUT_SCALE stretches every timeout
on a slow machine. docs/WALKTHROUGH.md says what each step shows and what the
run does not show.
"""

import argparse
import asyncio
import contextlib
import hashlib
import http.server
import importlib
import io
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.kernel import NSBOSKernel, posture
from core.kernel.data_plane import (
    agent_manifest,
    agents_cli,
    audit_cli,
    keys_cli,
)
from core.kernel.gateway import gateway_enabled
from core.kernel.gateway.service import gateway_socket_path
from core.kernel.gateway.start import build_gateway
from core.kernel.inference import models_cli

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"
SOFTHSM_MODULES = (
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
)
TOKEN = "operator"
# The software token's own PIN. It guards nothing: the token is made here and
# lives in the work directory. It is never printed.
CARD_PIN = "482916"
OPERATOR = "walk-op"
MODEL = "walk-model:1b"
UNSIGNED_MODEL = "unsigned:1b"
REPLY = "The walkthrough engine says hello."
MODEL_BYTES = b"walkthrough model weights, a few bytes standing in for a file"
KERNEL_START = [sys.executable, "-m", "core.kernel"]
STEP_NAMES = {
    1: "install a fresh store",
    2: "enrol an operator with a card",
    3: "sponsor agents with signed limits",
    4: "start the gateway against the fake engine",
    5: "run agent code in the sandbox through the gateway",
    6: "show the governance: rate, budget and unsigned models",
    7: "trip the runaway guard and release it with the card",
    8: "verify the audit log chain",
    9: "export the audit log and verify the export",
    10: "read the posture report",
    11: "run the pilot checklist commands that run offline",
}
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
POLICY_NAME = "api_policy.json"
TOKENS_REPORTED = (300, 30)  # prompt and output tokens the engine reports


class Skip(Exception):
    """A step that cannot run here, with the reason."""


class Fail(Exception):
    """A step that ran and did not hold, with the reason."""


@dataclass
class Result:
    step: int
    name: str
    status: str
    reason: str
    details: list = field(default_factory=list)
    seconds: float = 0.0

    def as_dict(self) -> dict:
        found = {
            "step": self.step,
            "name": self.name,
            "status": self.status,
            "reason": self.reason,
            "seconds": round(self.seconds, 1),
        }
        if self.details:
            found["details"] = self.details
        return found


@dataclass
class Report:
    results: list
    head: str

    @property
    def failed(self) -> list:
        return [r for r in self.results if r.status == FAIL]

    @property
    def skipped(self) -> list:
        return [r for r in self.results if r.status == SKIP]

    @property
    def ok(self) -> bool:
        return not self.failed


class Terminal(io.StringIO):
    """Standard input as a terminal at which a person types."""

    def isatty(self):
        return True


SCALE_MAX = 20.0


def scaled(seconds: float) -> float:
    """A timeout, stretched by NGARI_WALKTHROUGH_TIMEOUT_SCALE (default 1). A
    value that is not a finite number is 1, and the factor is held between 1
    and 20, so a mistyped setting never makes a wait endless."""
    try:
        scale = float(os.environ.get("NGARI_WALKTHROUGH_TIMEOUT_SCALE", "1"))
    except ValueError:
        scale = 1.0
    if not math.isfinite(scale):
        scale = 1.0
    return seconds * min(max(scale, 1.0), SCALE_MAX)


# What the checks of a step hold to. Each takes what the step saw and raises
# Fail with the reason when it is not what the step must show.


# The probe that runs on the host and in the sandbox: one connection to the
# engine's port. It says `connected` as soon as the connection is made, whatever
# happens to the request after it, and names why a connection failed: a
# refusal, a timeout or another error.
PROBE_CODE = """
import errno, socket


def probe(port):
    try:
        link = socket.create_connection(("127.0.0.1", port), timeout=2)
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        name = errno.errorcode.get(exc.errno, "unknown")
        if exc.errno in (errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH):
            return "refused:" + name
        return "error:" + name
    try:
        link.sendall(b"GET /direct-probe HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
        link.recv(1)
    except OSError:
        pass
    return "connected"
"""
# The only answers that show the sandbox has no route to the port.
REFUSALS = ("refused:ECONNREFUSED", "refused:ENETUNREACH", "refused:EHOSTUNREACH")


def check_direct(control: str, control_seen: int, direct: str, seen: int) -> None:
    """Agent code in the sandbox has no route to the engine's port. The same
    probe made from the host must connect and be seen by the engine exactly
    once, so that the probe is known to work. The sandbox's must then be
    refused, not time out or fail otherwise, and the engine must not see it."""
    if control != "connected":
        raise Fail(
            "the probe from the host did not connect to the engine's port "
            f"({control}), so the sandbox's refusal shows nothing"
        )
    if control_seen != 1:
        raise Fail("the engine did not see the host's probe exactly once")
    if direct not in REFUSALS:
        if direct == "connected":
            raise Fail("the sandboxed code reached the engine's port directly")
        raise Fail(f"the sandboxed connection did not end in a refusal ({direct})")
    if seen != control_seen:
        raise Fail(
            "the engine was asked for something that did not come through the gateway"
        )


def check_rate(seen: list) -> None:
    """What Analyst's run saw: an unsigned model refused, a model its manifest
    does not grant refused, then served until its rate is used up and 429."""
    if len(seen) < 3:
        raise Fail("the run saw too few replies")
    if seen[0] != [403, "model not verified"]:
        raise Fail("a model the signed list does not hold was not refused")
    if seen[1] != [403, "model not permitted"]:
        raise Fail("a model the manifest does not grant was not refused")
    served = seen[2:]
    if served[0][0] != 200 or served[-1] != [429, "rate limit exceeded"]:
        raise Fail("the rate limit did not refuse a request with 429")
    if any(reply[0] != 200 for reply in served[:-1]):
        raise Fail("a request was refused before the rate limit")


def check_budget(seen: list) -> None:
    """What Capped's run saw: one request served, the next refused 429 for
    the token budget."""
    if seen != [[200, ""], [429, "token budget exceeded"]]:
        raise Fail("the token budget did not refuse the second request with 429")


def check_trip(held, task: str, asked: int) -> None:
    """The runaway trip: the agent is paused by the step ceiling of the task
    that ran, and the engine was asked for no more than the ceiling."""
    if not held:
        raise Fail("the runaway task did not pause the agent")
    if held.get("task") != task or held.get("limit") != "task_steps":
        raise Fail("the trip is not the task's step ceiling")
    if asked != 2:
        raise Fail(f"the engine was asked {asked} times, not the 2 the ceiling allows")


def check_open_trip(
    trip: str, trips_code: int, trips_out: str, check_code: int
) -> None:
    """While the trip is open `agents trips` lists it and exits 1, and the
    paused agent's manifest does not check."""
    if trips_code != 1 or trip not in trips_out:
        raise Fail("`agents trips` does not list the open trip")
    if check_code != 1:
        raise Fail("a paused agent's manifest still checks")


def check_export(code: int, out: str, anchored: bool) -> None:
    """The receiver's check of the export. On a software TPM store it must be
    tied to the node by a signed checkpoint; a links-only check does not
    pass there. On a file store it is links only."""
    lines = out.splitlines()
    head = lines[0] if lines else ""
    if code != 0:
        raise Fail(f"audit verify-export exited {code}: " + " ".join(out.split())[:120])
    if anchored:
        if (
            head != "audit verify-export: verified"
            or "signed checkpoint(s) match" not in out
        ):
            raise Fail("the export is not covered by a signed checkpoint")
    elif head != "audit verify-export: verified, links only":
        raise Fail("the export was not checked for links")


POSTURE_NAMED = (
    "key_provider",
    "key_hardware_bound",
    "keystore",
    "air_gap",
    "audit_log",
    "runaway_trips",
    "engines_bypass",
)
# What the report gives on this machine: the log verifies and no trip is
# open, the software TPM is not hardware, and the fake engine listens on
# loopback where a host process can reach it.
POSTURE_EXPECTED = {
    "audit_log": "pass",
    "runaway_trips": "pass",
    "key_hardware_bound": "fail",
    "engines_bypass": "fail",
}


def check_posture(checks: list) -> None:
    """The report holds the named checks and says what it says on this
    machine."""
    by = {c.get("name"): c.get("status") for c in checks}
    for needed in POSTURE_NAMED:
        if needed not in by:
            raise Fail(f"the report has no {needed} check")
    for name, wanted in POSTURE_EXPECTED.items():
        if by[name] != wanted:
            raise Fail(f"posture gives {name} as {by[name]}, not {wanted}")


def wait_until(test, seconds: float, pause: float = 0.1):
    """The first true value test() gives within seconds, else None."""
    end = time.monotonic() + scaled(seconds)
    while True:
        found = test()
        if found:
            return found
        if time.monotonic() >= end:
            return None
        time.sleep(pause)


# -- the fake engine ---------------------------------------------------------------------


class FakeEngine:
    """A server on loopback that answers as Ollama does for what the
    walkthrough asks: the model list (/api/tags), the native chat the kernel's
    own tool loop uses (/api/chat) and the OpenAI-form chat the gateway relays
    (/v1/chat/completions). It keeps each request's method and path. The
    native chat answers every request with a tool call for a new city, so a
    loop that trusts it never ends."""

    def __init__(self, model: str, digest: str, size: int, reply: str):
        self.model, self.digest, self.size, self.reply = model, digest, size, reply
        self.requests: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        self._cities = 0
        engine = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def _send(self, body: dict):
                data = json.dumps(body).encode()
                head = (
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(data)}\r\n\r\n"
                )
                self.wfile.write(head.encode() + data)

            def do_GET(self):
                engine._note("GET", self.path)
                if self.path == "/api/tags":
                    self._send(engine._tags())
                else:
                    self.send_error(404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                engine._note("POST", self.path)
                if self.path == "/v1/chat/completions":
                    self._send(engine._completion())
                elif self.path == "/api/chat":
                    self._send(engine._native_chat())
                else:
                    self.send_error(404)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _note(self, method: str, path: str) -> None:
        with self._lock:
            self.requests.append((method, path))

    def count(self, method: str, path: str) -> int:
        with self._lock:
            return sum(1 for seen in self.requests if seen == (method, path))

    def _tags(self) -> dict:
        return {
            "models": [
                {
                    "name": self.model,
                    "model": self.model,
                    "size": self.size,
                    "digest": self.digest,
                    "modified_at": "2026-01-01T00:00:00Z",
                }
            ]
        }

    def _completion(self) -> dict:
        prompt, output = TOKENS_REPORTED
        return {
            "id": "chatcmpl-walk",
            "object": "chat.completion",
            "created": 1700000000,
            "model": self.model,
            "system_fingerprint": "fp_walk",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": self.reply},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": output,
                "total_tokens": prompt + output,
            },
        }

    def _native_chat(self) -> dict:
        with self._lock:
            self._cities += 1
            city = f"city-{self._cities}"
        call = {"function": {"name": "get_weather", "arguments": {"city": city}}}
        return {
            "model": self.model,
            "message": {"role": "assistant", "content": "", "tool_calls": [call]},
            "done": True,
            "prompt_eval_count": 10,
            "eval_count": 5,
        }

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


# -- the receiver of the audit export ---------------------------------------------------------


class Receiver:
    """A TCP listener on loopback that appends every byte it is sent to a
    file, as a log shipper that stores the stream would."""

    def __init__(self, path: Path):
        self.path = path
        path.write_bytes(b"")
        self._stop = False
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self._conns: list[socket.socket] = []
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            self._conns.append(conn)
            threading.Thread(target=self._take, args=(conn,), daemon=True).start()

    def _take(self, conn: socket.socket):
        with self.path.open("ab") as stored:
            while True:
                try:
                    data = conn.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                stored.write(data)
                stored.flush()

    def last_uid(self) -> str | None:
        """The hash of the last entry held: the `metadata.uid` of the last
        octet-counted frame that is an event."""
        data = self.path.read_bytes()
        found = None
        at = 0
        while at < len(data):
            space = data.find(b" ", at)
            if space < 0 or not data[at:space].isdigit():
                break
            end = space + 1 + int(data[at:space])
            if end > len(data):
                break
            message = data[space + 1 : end]
            at = end
            start = message.find(b"\xef\xbb\xbf")
            if start < 0:
                continue
            try:
                event = json.loads(message[start + 3 :])
            except ValueError:
                continue
            uid = event.get("metadata", {}).get("uid")
            if uid:
                found = uid
        return found

    def close(self) -> None:
        self._stop = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        self._sock.close()
        for conn in self._conns:
            with contextlib.suppress(OSError):
                conn.close()


# -- the walkthrough ----------------------------------------------------------------------------


class Walk:
    def __init__(
        self,
        workdir,
        out,
        *,
        require_card=False,
        require_bwrap=False,
        require_tpm=False,
    ):
        self.work = Path(workdir).resolve()
        self.out = out
        self.require = {
            "card": require_card or os.environ.get("NGARI_REQUIRE_PKCS11_SIM") == "1",
            "bwrap": require_bwrap or os.environ.get("NGARI_REQUIRE_BWRAP") == "1",
            "tpm": require_tpm or os.environ.get("NGARI_REQUIRE_TPM_SIM") == "1",
        }
        self.data = self.work / "data"
        self.store = self.data / "sovereign"
        self.log = self.store / "audit" / "sovereign_audit.log"
        self.pin_file = self.work / "pin"
        self.operator_pem = self.work / "operator.pem"
        self.results: list[Result] = []
        self.secrets: set[str] = {CARD_PIN}
        self.engine: FakeEngine | None = None
        self.receiver: Receiver | None = None
        self.exporter = None
        self.kernel = None
        self.gateway = None
        self.card_ready = False
        self.provider = "file"
        self.agents: dict[str, str] = {}
        self.model_facts: tuple[str, int] = ("", 0)
        self.refusals: set[str] = set()
        self.sub: list[dict] = []
        self.kernel_runs = 0
        self.degraded: list[str] = []
        self.last_output = self.work / "kernel.out"

    # -- output -------------------------------------------------------------------------------

    def scrub(self, text: str) -> str:
        for secret in self.secrets:
            if secret:
                text = re.sub(
                    rf"(?<![0-9A-Za-z]){re.escape(secret)}(?![0-9A-Za-z])",
                    "<hidden>",
                    text,
                )
        return text

    def say(self, text: str = "") -> None:
        print(self.scrub(text), file=self.out, flush=True)

    # -- running a step ----------------------------------------------------------------------

    def status_of(self, number: int) -> str | None:
        for result in self.results:
            if result.step == number:
                return result.status
        return None

    def step(self, number: int, function, needs=()) -> Result:
        name = STEP_NAMES[number]
        details: list = []
        self.sub = details
        status, reason = PASS, ""
        began = time.monotonic()
        blocked = [n for n in needs if self.status_of(n) != PASS]
        if blocked:
            status = SKIP
            why = "was skipped" if self.status_of(blocked[0]) == SKIP else "failed"
            reason = f"not run: step {blocked[0]} {why}"
        else:
            noise = io.StringIO()
            try:
                with contextlib.redirect_stderr(noise):
                    reason = function() or ""
            except Skip as exc:
                status, reason = SKIP, str(exc)
            except Fail as exc:
                status, reason = FAIL, str(exc)
            except Exception as exc:  # noqa: BLE001 - a step that breaks is a FAIL
                status = FAIL
                reason = f"{type(exc).__name__}: {str(exc)[:160]}"
            self.keep_log(number, noise.getvalue())
        result = Result(number, name, status, reason, details, time.monotonic() - began)
        self.results.append(result)
        self.say(f"{number:>2}. {status}  {name}: {reason}")
        for line in details:
            self.say(f"      {line['status']}  {line['name']}: {line['reason']}")
        return result

    def keep_log(self, number: int, text: str) -> None:
        """What the step's libraries logged, kept beside the summary."""
        if text.strip():
            with (self.work / "steps.log").open("a") as kept:
                kept.write(self.scrub(f"-- step {number}\n{text}\n"))

    def missing(self, kind: str, what: str):
        """Skip a step for a tool this machine lacks, or fail it when the
        run requires that tool."""
        if self.require[kind]:
            raise Fail(f"{what} is required and is not available")
        raise Skip(f"{what} is not available on this machine")

    # -- helpers ----------------------------------------------------------------------------------

    def env(self) -> dict:
        return dict(os.environ)

    def env_set(self, **values) -> None:
        os.environ.update(values)

    def call(self, cli, argv, typed: str | None = None):
        """Run a command of the kernel in this process: (status, stdout,
        stderr). `typed` is what a person types at the terminal."""
        out, err = io.StringIO(), io.StringIO()
        saved = sys.stdin
        if typed is not None:
            sys.stdin = Terminal(typed)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = cli(list(argv), self.env())
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
        finally:
            sys.stdin = saved
        return code, out.getvalue(), err.getvalue()

    def command(self, argv, env=None, timeout=60.0, cwd=ROOT):
        """Run a command in a process of its own: (status, stdout, stderr)."""
        run = subprocess.run(
            [str(a) for a in argv],
            cwd=cwd,
            env=env or self.env(),
            capture_output=True,
            text=True,
            timeout=scaled(timeout),
            check=False,
        )
        return run.returncode, run.stdout, run.stderr

    def entries(self, *actions, log: Path | None = None) -> list[dict]:
        path = log or self.log
        if not path.exists():
            return []
        found = []
        for line in path.read_text().splitlines():
            with contextlib.suppress(ValueError):
                found.append(json.loads(line))
        return [e for e in found if not actions or e.get("action") in actions]

    def logged(self, *actions: str) -> None:
        """Fail unless the log holds an entry of each action."""
        for action in actions:
            if not self.entries(action):
                raise Fail(f"the log has no {action} entry")

    def head(self) -> str:
        found = self.entries()
        return found[-1]["hash"] if found else ""

    def need(self, code: int, what: str, *shown: str) -> None:
        if code != 0:
            extra = " ".join(" ".join(s.split()) for s in shown if s)[:140]
            raise Fail(f"{what} exited {code}" + (f": {extra}" if extra else ""))

    def run_kernel(self, extra: dict | None = None, data: Path | None = None):
        """A context manager for `python -m core.kernel` on a data directory:
        it yields the process once `kernel_started` is in the log, and ends
        it with SIGINT."""
        return _RunningKernel(self, extra or {}, data or self.data)

    # -- step 1 ------------------------------------------------------------------------------

    def software_tpm(self) -> str | None:
        """libtpms:STATE for a software TPM made in the work directory, or
        None when tpm2-tools cannot make one. An explicit TCTI never falls
        back to the machine's chip."""
        if shutil.which("tpm2_startup") is None:
            return None
        directory = self.work / "tpm"
        directory.mkdir(parents=True, exist_ok=True)
        tcti = f"libtpms:{directory / 'state'}"
        env = {**self.env(), "TPM2TOOLS_TCTI": tcti, "TSS2_LOG": "all+NONE"}
        run = subprocess.run(
            ["tpm2_startup", "-c"],
            cwd=directory,
            env=env,
            capture_output=True,
            check=False,
            timeout=scaled(30),
        )
        return tcti if run.returncode == 0 else None

    def install(self):
        self.work.mkdir(parents=True, exist_ok=True)
        os.chmod(self.work, 0o700)
        self.env_set(NGARI_DATA_DIR=str(self.data))
        tcti = self.software_tpm()
        if tcti:
            self.env_set(NGARI_KEY_PROVIDER="tpm2", NGARI_TPM_TCTI=tcti)
            self.provider = "tpm2"
        elif self.require["tpm"]:
            raise Fail("a software TPM is required and tpm2-tools cannot make one")
        if self.data.exists():
            raise Fail("the data directory is not new")
        with self.run_kernel() as proc:
            if proc is None:
                raise Fail("the kernel did not record its start")
        code, out, err = self.call(keys_cli.cli, ["status"])
        self.need(code, "keys status", err)
        status = json.loads(out)
        if status["selected_provider"] != self.provider:
            raise Fail("the store is not on the provider that was asked for")
        if self.provider == "tpm2":
            keystore = status["keystore"]
            if not (keystore["present"] and keystore["sealed_kek"]["present"]):
                raise Fail("the new tpm2 store has no keystore")
            kinds = sorted(k["algorithm"] for k in keystore["contents"]["keys"])
            if kinds != ["aes-256-gcm", "aes-256-gcm", "hmac-sha256"]:
                raise Fail("the keystore does not hold the expected keys")
            held = (
                "a software TPM store with a keystore (AES-256-GCM records and state "
                "keys, an HMAC audit key)"
            )
        else:
            held = "a file-key store (no software TPM here)"
            self.degraded.append("the store is a file store, not a software TPM store")
        code, out, err = self.call(audit_cli.cli, ["verify"])
        self.need(code, "audit verify", err)
        if not self.entries("kernel_started"):
            raise Fail("the log has no kernel_started entry")
        return f"{held}; {out.strip()}"

    # -- step 2 ------------------------------------------------------------------------------

    def softhsm_module(self) -> str | None:
        if not (shutil.which("softhsm2-util") and shutil.which("pkcs11-tool")):
            return None
        for module in SOFTHSM_MODULES:
            if Path(module).exists():
                return module
        return None

    def secure_run(self, argv, cwd) -> None:
        run = subprocess.run(
            argv,
            cwd=cwd,
            env=self.env(),
            capture_output=True,
            check=False,
            timeout=scaled(60),
        )
        if run.returncode != 0:
            raise Fail(f"{argv[0]} failed")

    def make_card(self, module: str) -> None:
        """A SoftHSM token with an EC P-256 key and its certificate under
        object id 01, as a PIV card holds them."""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        root = self.work / "card"
        (root / "tokens").mkdir(parents=True)
        conf = root / "softhsm2.conf"
        conf.write_text(
            f"directories.tokendir = {root / 'tokens'}\n"
            "objectstore.backend = file\nlog.level = ERROR\n"
        )
        self.env_set(
            SOFTHSM2_CONF=str(conf),
            NGARI_PKCS11_MODULE=module,
            NGARI_PKCS11_TOKEN=TOKEN,
            NGARI_PKCS11_KEY_ID="01",
        )
        self.secure_run(
            ["softhsm2-util", "--init-token", "--free", "--label", TOKEN,
             "--so-pin", "87654321", "--pin", CARD_PIN],
            root,
        )  # fmt: skip
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Walkthrough Operator")]
        )
        start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
            days=1
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        key_file, cert_file = root / "key.der", root / "cert.der"
        key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.DER))
        try:
            for file, kind in ((key_file, "privkey"), (cert_file, "cert")):
                self.secure_run(
                    ["pkcs11-tool", "--module", module, "--token-label", TOKEN,
                     "--login", "--pin", CARD_PIN, "--write-object", file.name,
                     "--type", kind, "--id", "01"],
                    root,
                )  # fmt: skip
        finally:
            key_file.unlink(missing_ok=True)
        self.pin_file.write_text(CARD_PIN + "\n")
        self.pin_file.chmod(0o600)

    def enrol(self):
        module = self.softhsm_module()
        if module is None:
            self.missing("card", "SoftHSM (softhsm2-util, pkcs11-tool, libsofthsm2)")
        self.make_card(module)
        pin = str(self.pin_file)
        code, out, err = self.call(
            keys_cli.cli,
            ["card-check", "--pin-file", pin, "--out", str(self.operator_pem)],
        )
        self.need(code, "keys card-check", err)
        if "the card signed a fresh challenge" not in out:
            raise Fail("the card did not sign the challenge")
        code, out, err = self.call(
            keys_cli.cli,
            ["pin-operator", "--cert", str(self.operator_pem), "--user", OPERATOR,
             "--name", "Walkthrough Operator", "--card-pin-file", pin],
        )  # fmt: skip
        self.need(code, "keys pin-operator", err)
        code, out, err = self.call(keys_cli.cli, ["card-check", "--pin-file", pin])
        self.need(code, "keys card-check after pinning", err)
        if "pinned on this store: yes" not in out:
            raise Fail("the card's certificate is not pinned after pin-operator")
        if not [
            e for e in self.entries("operator_pinned") if e["resource"] == OPERATOR
        ]:
            raise Fail("the log has no operator_pinned entry")
        self.card_ready = True
        return (
            "the card signed a fresh challenge; its certificate is pinned for "
            f"operator {OPERATOR} and recorded as operator_pinned"
        )

    # -- step 3 ------------------------------------------------------------------------------

    def sponsor(self, agent: str, kind: str, *options) -> None:
        code, _out, err = self.call(
            agents_cli.cli,
            ["sponsor", agent, "--type", kind, "--days", "30", *options,
             "--pin-file", str(self.pin_file)],
        )  # fmt: skip
        self.need(code, f"agents sponsor {agent}", err)
        code, _out, err = self.call(agents_cli.cli, ["check", agent])
        self.need(code, f"agents check {agent}", err)

    def pin_models(self) -> tuple[str, int]:
        """A model owner's signed list, pinned on the store. The owner's key is
        made here and its private half is removed once the list is signed."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        folder = self.work / "owner"
        folder.mkdir(mode=0o700)
        digest, size = hashlib.sha256(MODEL_BYTES).hexdigest(), len(MODEL_BYTES)
        key = ec.generate_private_key(ec.SECP256R1())
        private, public = folder / "signer.key", folder / "signer.pub"
        private.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        private.chmod(0o600)
        public.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        manifest = folder / "manifest.json"
        try:
            code, _out, err = self.call(
                models_cli.cli,
                ["sign", "--key", str(private), "--unencrypted-key", "--out",
                 str(manifest), "--entry", f"{MODEL}={digest}:{size}"],
            )  # fmt: skip
        finally:
            private.unlink(missing_ok=True)
        self.need(code, "models sign", err)
        code, _out, err = self.call(models_cli.cli, ["pin", "--key", str(public)])
        self.need(code, "models pin", err)
        shutil.copy(manifest, self.store / "models" / "manifest.json")
        return digest, size

    def sponsor_agents(self):
        self.model_facts = self.pin_models()
        policy = self.store / POLICY_NAME
        clients = [{"uid": os.geteuid(), "groups": ["gateway"]}]
        policy.write_text(json.dumps({"version": 1, "clients": clients}))
        policy.chmod(0o600)
        self.sponsor(
            "Analyst", "analyst",
            "--model", MODEL, "--model", UNSIGNED_MODEL,
            "--tokens-per-day", "1000000", "--requests-per-minute", "2",
            "--max-tokens", "256", "--concurrent", "2",
        )  # fmt: skip
        self.sponsor(
            "Capped", "analyst",
            "--model", MODEL,
            "--tokens-per-day", "900", "--requests-per-minute", "60",
            "--max-tokens", "64", "--concurrent", "1",
        )  # fmt: skip
        self.sponsor("Worker", "worker", "--task-steps", "2", "--task-for", "Worker")
        facts = agent_manifest.check_agent(self.store, "Analyst")
        filed = json.loads(
            agent_manifest.manifest_path(self.store, "Analyst").read_text()
        )
        if filed.get("version") != 2 or filed["limits"].get("requests_per_minute") != 2:
            raise Fail("the manifest does not carry its signed limits")
        if facts["sponsor"] != OPERATOR:
            raise Fail("the manifest is not sponsored by the enrolled operator")
        if len(self.entries("agent_sponsored")) < 3:
            raise Fail("the log does not hold three agent_sponsored entries")
        return (
            "version 2 manifests signed by the card for Analyst (2 requests a minute), "
            "Capped (900 tokens a day) and Worker (2 steps a task); the model list "
            "is signed and pinned"
        )

    # -- step 4 ------------------------------------------------------------------------------

    def start_gateway(self):
        digest, size = self.model_facts
        self.engine = FakeEngine(MODEL, digest, size, REPLY)
        self.env_set(
            NGARI_GATEWAY="1", NGARI_ENGINE_ADDRESS=f"127.0.0.1:{self.engine.port}"
        )
        if not gateway_enabled(self.env()):
            raise Fail("the gateway setting is not on")
        self.kernel = NSBOSKernel()
        self.kernel.start()
        for name, kind in (
            ("Analyst", "analyst"),
            ("Capped", "analyst"),
            ("Worker", "worker"),
        ):
            self.agents[name] = self.kernel.register_agent(name, kind)
        self.gateway = build_gateway(self.kernel, self.env())
        self.gateway.start()
        if not gateway_socket_path(self.data).exists():
            raise Fail("the gateway has no socket")
        if not self.entries("gateway_started"):
            raise Fail("the log has no gateway_started entry")
        return (
            "the kernel built and started the gateway (NGARI_GATEWAY=1) on its Unix "
            f"socket, against the engine on 127.0.0.1:{self.engine.port}"
        )

    # -- steps 5 and 6 -----------------------------------------------------------------------

    def need_bwrap(self) -> None:
        """Skip, or fail when the run requires it, if bubblewrap is missing."""
        if shutil.which("bwrap") is None:
            self.missing("bwrap", "bubblewrap")

    def run_agent(self, agent: str, code: str) -> dict:
        """Run code as agent in the sandbox through the launcher. The code
        prints one JSON object, which is returned."""
        self.need_bwrap()
        result = self.gateway.launcher.run(
            agent, code, timeout=int(scaled(60)), seccomp_level="restricted"
        )
        if result.error or result.exit_code != 0:
            raise Fail(
                f"the run of {agent} failed ({result.error or result.exit_code})"
            )
        lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
        if not lines:
            raise Fail(f"the run of {agent} printed no result")
        return json.loads(lines[-1])

    def host_probe(self) -> tuple[str, int]:
        """The probe, run on the host in a process of its own: what it said
        and how many times the engine has been asked for the probe's path."""
        run = subprocess.run(
            # Isolated mode: the probe needs nothing from the inherited cwd or
            # PYTHONPATH, and nothing there may shadow the standard library.
            [
                sys.executable,
                "-I",
                "-c",
                PROBE_CODE + f"print(probe({self.engine.port}))",
            ],
            capture_output=True,
            text=True,
            timeout=scaled(30),
            check=False,
        )
        said = run.stdout.strip() or f"no answer ({run.returncode})"
        wait_until(lambda: self.engine.count("GET", "/direct-probe") >= 1, 5)
        return said, self.engine.count("GET", "/direct-probe")

    def sandbox_run(self):
        # Before anything is spawned: a machine without bubblewrap stops here.
        self.need_bwrap()
        control, control_seen = self.host_probe()
        code = (
            "import json, ngari_gateway as g\n"
            + PROBE_CODE
            + f"messages = [{{'role': 'user', 'content': 'hello'}}]\n"
            f"reply = g.chat({MODEL!r}, messages, max_tokens=64)\n"
            f"direct = probe({self.engine.port})\n"
            "print(json.dumps({'content': reply['choices'][0]['message']['content'],"
            " 'models': g.models(), 'direct': direct}))\n"
        )
        found = self.run_agent("Analyst", code)
        check_direct(
            control,
            control_seen,
            found["direct"],
            self.engine.count("GET", "/direct-probe"),
        )
        if found["content"] != REPLY:
            raise Fail("the run did not get the engine's reply")
        if found["models"] != [MODEL]:
            raise Fail("the run's model list is not the signed one the agent may use")
        if self.engine.count("POST", "/v1/chat/completions") < 1:
            raise Fail("the engine was not asked")
        if not (self.entries("gateway_request") and self.entries("gateway_call")):
            raise Fail("the log has no gateway_request and gateway_call entries")
        revoked = [
            e
            for e in self.entries("gateway_key_revoked")
            if e["details"].get("reason") == "run"
        ]
        if not revoked:
            raise Fail("the run's key was not revoked when the run ended")
        return (
            "agent code in bubblewrap sent a chat request through its inherited "
            "descriptor and got the engine's reply, and its own connection to the "
            f"engine's port was refused ({found['direct']}) where the host's "
            "connected; the run's key was minted, used and revoked"
        )

    def governance(self):
        ask = (
            "import json, ngari_gateway as g\n"
            "def ask(model):\n"
            "    try:\n"
            "        g.chat(model, [{'role': 'user', 'content': 'hi'}], max_tokens=64)\n"
            "        return [200, '']\n"
            "    except g.GatewayError as exc:\n"
            "        return [exc.status, exc.message]\n"
        )
        rate = (
            ask
            + "seen = []\n"
            + f"seen.append(ask({UNSIGNED_MODEL!r}))\n"
            + "seen.append(ask('not-granted:7b'))\n"
            + "for _ in range(5):\n"
            + f"    seen.append(ask({MODEL!r}))\n"
            + "    if seen[-1][0] == 429:\n"
            + "        break\n"
            + "print(json.dumps({'seen': seen}))\n"
        )
        check_rate(self.run_agent("Analyst", rate)["seen"])
        budget = (
            ask
            + "seen = []\n"
            + "for _ in range(3):\n"
            + f"    seen.append(ask({MODEL!r}))\n"
            + "    if seen[-1][0] != 200:\n"
            + "        break\n"
            + "print(json.dumps({'seen': seen}))\n"
        )
        check_budget(self.run_agent("Capped", budget)["seen"])
        self.refusals = {"rate", "budget", "model refused", "model not listed"}
        return (
            "Analyst: an unsigned model 403, a model it was not granted 403, then the "
            "rate limit 429; Capped: one request served, the next 429 for its token budget"
        )

    # -- step 7 ------------------------------------------------------------------------------

    def runaway(self):
        flat = importlib.import_module("inference")
        manager = self.kernel.inference_manager()
        client = flat.OllamaInterface(base_url=f"http://127.0.0.1:{self.engine.port}")
        if not client.available:
            raise Fail("the kernel's engine client cannot reach the fake engine")
        manager.engines[flat.InferenceEngine.OLLAMA] = client
        previous = flat.get_tool_dispatcher()
        flat.set_tool_dispatcher(
            lambda calls: [{"role": "tool", "content": "{}"}] * len(calls)
        )
        try:
            worker = self.agents["Worker"]

            def loop(payload):
                return manager.chat_with_tools(
                    MODEL, [], [WEATHER], max_iterations=1000
                )

            scheduler = self.kernel.agent_runtime.scheduler
            scheduler.register_handler("work", loop)
            task = self.kernel.create_task(worker, "work", {}, by=worker)
            asyncio.run(scheduler.process_queue())
        finally:
            flat.set_tool_dispatcher(previous)
        held = agent_manifest.pause(self.store, "Worker")
        asked = self.engine.count("POST", "/api/chat")
        check_trip(held, task, asked)
        trip = held["trip"]
        self.logged("runaway_tripped")
        trips = self.call(agents_cli.cli, ["trips"])
        checked = self.call(agents_cli.cli, ["check", "Worker"])
        check_open_trip(trip, trips[0], trips[1], checked[0])
        code, out, err = self.call(
            agents_cli.cli,
            ["release", trip, "--resume", "--extend", "task_steps", "2",
             "--pin-file", str(self.pin_file)],
            typed="Worker\n",
        )  # fmt: skip
        self.need(code, "agents release", err)
        code, out, err = self.call(agents_cli.cli, ["trips"])
        self.need(code, "agents trips after the release", out, err)
        code, out, err = self.call(agents_cli.cli, ["check", "Worker"])
        self.need(code, "agents check after the release", err)
        self.logged("runaway_released")
        return (
            "a scripted loop was stopped at its 2-step ceiling and the agent paused; "
            f"the card released trip {trip} and the agent checks again"
        )

    # -- step 8 ------------------------------------------------------------------------------

    def stop_kernel(self) -> None:
        kernel, self.kernel, self.gateway = self.kernel, None, None
        if kernel is not None:
            kernel.stop()

    def verify_log(self):
        self.stop_kernel()
        code, out, err = self.call(audit_cli.cli, ["verify"])
        self.need(code, "audit verify", err)
        entries = self.entries()
        actions = {e["action"] for e in entries}
        wanted: set[str] = set()
        if self.status_of(2) == PASS:
            wanted |= {"operator_pinned"}
        if self.status_of(3) == PASS:
            wanted |= {"agent_sponsored"}
        if self.status_of(4) == PASS:
            wanted |= {"gateway_started", "gateway_stopped"}
        if self.status_of(5) == PASS:
            wanted |= {"gateway_request", "gateway_call", "gateway_key_minted"}
        if self.status_of(7) == PASS:
            wanted |= {"runaway_tripped", "runaway_released"}
        if wanted - actions:
            raise Fail("the log lacks " + ", ".join(sorted(wanted - actions)))
        seen = {
            e["details"].get("reason")
            for e in entries
            if e["action"] == "gateway_refused"
        }
        if not self.refusals <= seen:
            raise Fail(
                "the log lacks the refusals " + ", ".join(sorted(self.refusals - seen))
            )
        return f"{out.strip()}; the log holds the entries of the steps that ran"

    # -- step 9 ------------------------------------------------------------------------------

    def export(self):
        self.receiver = Receiver(self.work / "received.log")
        code, _out, err = self.call(
            audit_cli.cli,
            ["export", "target", "set", "--tcp", f"127.0.0.1:{self.receiver.port}"],
        )
        self.need(code, "audit export target set", err)
        self.exporter = subprocess.Popen(
            [*KERNEL_START, "audit", "export", "run"],
            cwd=ROOT,
            env=self.env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        anchored = self.provider == "tpm2"
        try:
            if not wait_until(lambda: self.receiver.last_uid() == self.head(), 90):
                raise Fail("the receiver did not receive the whole log")
            if anchored:
                code, _out, err = self.call(audit_cli.cli, ["checkpoint"])
                self.need(code, "audit checkpoint", err)
                if not wait_until(lambda: self.receiver.last_uid() == self.head(), 90):
                    raise Fail("the receiver did not receive the checkpoint entry")
        finally:
            self.stop_exporter()
        return self.verify_received(anchored)

    def verify_received(self, anchored: bool) -> str:
        """The receiver's check of what it stored."""
        copy = self.work / "received-copy.log"
        shutil.copy(self.receiver.path, copy)
        argv = ["verify-export", str(copy)]
        if anchored:
            code, out, err = self.call(audit_cli.cli, ["node-key"])
            self.need(code, "audit node-key", err)
            node = self.work / "node.pem"
            node.write_text(out.split("node ")[0])
            checkpoints = self.store / "audit" / "checkpoints"
            argv += ["--node-key", str(node), "--checkpoint-dir", str(checkpoints)]
        else:
            argv += ["--no-anchor"]
        code, out, err = self.call(audit_cli.cli, argv)
        check_export(code, out + err, anchored)
        if not anchored:
            self.degraded.append("the export was checked for links only")
        frames = copy.read_bytes().count(b"\xef\xbb\xbf")
        how = (
            "the last entry is covered by a checkpoint signed with the node's TPM key"
            if anchored
            else "links only: a file store has no signed checkpoint"
        )
        return f"{frames} messages reached the receiver on loopback and verified; {how}"

    def stop_exporter(self) -> None:
        proc, self.exporter = self.exporter, None
        if proc is not None and proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=scaled(30))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    # -- step 10 -----------------------------------------------------------------------------

    def read_posture(self):
        code, out, _err = self.call(posture.cli, ["--json"])
        if code not in (0, 1):
            raise Fail(f"posture exited {code}")
        report = json.loads(out)
        checks = report["checks"]
        for check in checks:
            self.sub.append(
                {
                    "status": check["status"],
                    "name": check["name"],
                    "reason": " ".join(check["reason"].split())[:110],
                }
            )
        check_posture(checks)
        return (
            f"{report['passed']} pass, {report['failed']} fail, {report['unverified']} "
            "unverified, printed as the report gives them"
        )

    # -- step 11 -----------------------------------------------------------------------------

    def pilot(self):
        return _Pilot(self).run()


class _RunningKernel:
    """`python -m core.kernel` on a data directory, from the start it records
    to a SIGINT, as a pilot runs it. A directory other than the walkthrough's
    own store is on the file provider."""

    def __init__(self, walk: Walk, extra: dict, data: Path):
        self.walk, self.extra, self.data = walk, extra, data
        self.proc = None

    def __enter__(self):
        walk = self.walk
        log = self.data / "sovereign" / "audit" / "sovereign_audit.log"
        before = len(walk.entries("kernel_started", log=log))
        env = {**walk.env(), "NGARI_DATA_DIR": str(self.data), **self.extra}
        env["PYTHONUNBUFFERED"] = "1"
        names = ["NGARI_GATEWAY", "NGARI_ENGINE_ADDRESS"]
        if self.data != walk.data:
            names += ["NGARI_KEY_PROVIDER", "NGARI_TPM_TCTI"]
        for name in names:
            env.pop(name, None)
        walk.kernel_runs += 1
        walk.last_output = walk.work / f"kernel-{walk.kernel_runs}.out"
        with walk.last_output.open("ab") as sink:
            self.proc = subprocess.Popen(
                KERNEL_START, cwd=ROOT, env=env, stdout=sink, stderr=sink
            )

        def up():
            if len(walk.entries("kernel_started", log=log)) <= before:
                return False
            # The banner follows the registration of the core agents.
            return "Data Sovereignty:" in walk.last_output.read_text(errors="replace")

        try:
            started = wait_until(up, 60)
        except BaseException:
            self.stop()
            raise
        if not started:
            self.stop()
            self.proc = None
            return None
        return self.proc

    def stop(self) -> int | None:
        proc = self.proc
        if proc is None:
            return None
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                return proc.wait(timeout=scaled(30))
            except subprocess.TimeoutExpired:
                proc.kill()
                return proc.wait()
        finally:
            # An interrupt of the wait must not leave the process behind.
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def __exit__(self, *exc):
        code = self.stop()
        if code not in (0, None) and exc[0] is None:
            raise Fail(f"the kernel stopped with status {code}")
        return False


def openssl_has_saltlen() -> bool:
    """Whether this machine's `openssl pkcs8` takes -saltlen (OpenSSL 3.2 and
    later), the one way it writes the 16-byte salt models sign requires."""
    try:
        shown = subprocess.run(
            ["openssl", "pkcs8", "-help"], capture_output=True, check=False,
            timeout=scaled(30),
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return False
    return b"-saltlen" in shown.stdout + shown.stderr


class _Pilot:
    """The commands of docs/PILOT_CHECKLIST.md that run offline here, in the
    page's order. The use cases that go on from one another share one pilot
    data directory, and the walkthrough's own store is left as it is. Where a
    use case needs a terminal, a network or hardware it is SKIP with the
    reason. The page's commands that ask for the card PIN or a passphrase at
    the terminal are given the option that reads it from a file."""

    def __init__(self, walk: Walk):
        self.w = walk
        self.base = walk.work / "pilot"
        self.base.mkdir()
        self.data = self.base / "data"
        self.log = self.data / "sovereign" / "audit" / "sovereign_audit.log"
        self.pin = ["--pin-file", str(walk.pin_file)]
        self.cmd_env = walk.env()
        self.cmd_env["NGARI_DATA_DIR"] = str(self.data)
        for name in (
            "NGARI_KEY_PROVIDER",
            "NGARI_TPM_TCTI",
            "NGARI_GATEWAY",
            "NGARI_ENGINE_ADDRESS",
        ):
            self.cmd_env.pop(name, None)

    def kernel_cmd(self, *argv, env=None):
        return self.w.command(
            [*KERNEL_START, *argv], env=env or self.cmd_env, timeout=90
        )

    def record(self, number: int, name: str, function, needs_card=False):
        try:
            if needs_card and not self.w.card_ready:
                raise Skip("needs the card of step 2")
            reason = function()
            status = PASS
        except Skip as exc:
            status, reason = SKIP, str(exc)
        except Fail as exc:
            status, reason = FAIL, str(exc)
        except Exception as exc:  # noqa: BLE001 - a use case that breaks is a FAIL
            status, reason = FAIL, f"{type(exc).__name__}: {str(exc)[:120]}"
        self.w.sub.append(
            {"status": status, "name": f"use case {number}, {name}", "reason": reason}
        )
        return status

    def start_and_stop(self, data=None, extra=None) -> None:
        with self.w.run_kernel(extra, data or self.data) as proc:
            if proc is None:
                raise Fail("the kernel did not record its start")

    def show(self, *actions, data=None, env=None) -> str:
        argv = ["audit", "show"]
        for action in actions:
            argv += ["--action", action]
        env = {**(env or self.cmd_env), "NGARI_DATA_DIR": str(data or self.data)}
        code, out, err = self.kernel_cmd(*argv, env=env)
        self.w.need(code, "audit show", err)
        return out

    def statuses(self, report: str) -> dict:
        found = {}
        for line in report.splitlines():
            words = line.split()
            if len(words) > 2 and words[0] in ("pass", "FAIL", "unverified"):
                found[words[1]] = words[0]
        return found

    def run(self):
        cases = (
            (1, "install from the offline kit", self.uc1, False),
            (2, "no off-machine socket", self.uc2, False),
            (3, "air-gap mode recorded", self.uc3, False),
            (4, "unsponsored agents recorded, then refused", self.uc4, False),
            (5, "enrol a card and sponsor an agent", self.uc5, True),
            (6, "suspend and resume with a card", self.uc6, True),
            (7, "verify the log and keep an anchor", self.uc7, False),
            (8, "sign an anchor with the card", self.uc8, True),
            (9, "check a model against the signed manifest", self.uc9, False),
            (10, "posture and the AI bill of materials", self.uc10, True),
            (11, "encrypt agent state", self.uc11, False),
            (12, "recover a store with a bundle", self.uc12, False),
            (13, "rotate a key", self.uc13, False),
        )
        outcomes = [self.record(n, name, fn, card) for n, name, fn, card in cases]
        if FAIL in outcomes:
            raise Fail(
                f"{outcomes.count(FAIL)} of 13 use cases failed, {outcomes.count(PASS)} passed"
            )
        if PASS not in outcomes:
            raise Skip("no use case could run here")
        return f"{outcomes.count(PASS)} passed, {outcomes.count(SKIP)} skipped, none failed"

    # Each use case runs the page's commands and then its success test.

    def uc1(self):
        raise Skip(
            "builds the kit with the network, and installs as root with the network cut"
        )

    def uc2(self):
        if shutil.which("unshare") is None:
            raise Skip("unshare is not installed")
        probe = self.w.command(
            ["unshare", "--net", "--map-root-user", "true"], timeout=20
        )
        if probe[0] != 0:
            raise Skip("this machine refuses a network namespace")
        script = "scripts/zero_egress.py"
        code, out, err = self.w.command(
            [sys.executable, script, "--require-namespace"],
            env=self.cmd_env,
            timeout=180,
        )
        self.w.need(code, "zero_egress.py", err)
        if '"verdict": "holds"' not in out:
            raise Fail("the report does not end with the verdict holds")
        return (
            "the kernel held no socket off the machine, on the host and with no network"
        )

    def uc3(self):
        self.start_and_stop()
        output = self.w.last_output.read_text(errors="replace")
        shown = self.show("key_provider")
        if "Air gap: on" not in output:
            raise Fail("the kernel did not log Air gap: on")
        lines = [line for line in shown.splitlines() if " key_provider " in line]
        if not lines or not all("air_gap=true" in line for line in lines):
            raise Fail("a key_provider line does not show air_gap=true")
        return f"Air gap: on was logged and {len(lines)} key_provider line shows air_gap=true"

    def uc4(self):
        folder = self.base / "monitor"
        env = {**self.cmd_env, "NGARI_DATA_DIR": str(folder)}
        log = folder / "sovereign" / "audit" / "sovereign_audit.log"
        self.start_and_stop(folder, {"NGARI_AGENT_ENFORCEMENT": "monitor"})
        shown = self.show("agent_would_deny", "kernel_started", data=folder)
        would = [line for line in shown.splitlines() if " agent_would_deny " in line]
        if len(would) != 6 or not all("reason=missing" in line for line in would):
            raise Fail("monitor mode did not record six agent_would_deny lines")
        if "agent_enforcement=monitor" not in shown:
            raise Fail("kernel_started does not show monitor mode")
        self.start_and_stop(folder)
        last = self.show("kernel_started", data=folder).splitlines()[-1]
        if "agent_enforcement=enforce" not in last:
            raise Fail("the last start does not show enforcement")
        code, _out, _err = self.kernel_cmd("agents", "check", "CEO", env=env)
        if code != 1 or len(self.w.entries("agent_denied", log=log)) != 6:
            raise Fail("enforcement did not refuse the six agents")
        return "monitor mode recorded six would-deny lines; enforcement refused the six and `agents check CEO` exits 1"

    def uc5(self):
        operator = self.base / "operator.pem"
        code, _out, err = self.kernel_cmd(
            "keys", "card-check", "--out", str(operator), *self.pin
        )
        self.w.need(code, "keys card-check", err)
        code, _out, err = self.kernel_cmd(
            "keys", "pin-operator", "--cert", str(operator),
            "--user", "pilot-op", "--name", "Pilot Operator",
            "--card-pin-file", str(self.w.pin_file),
        )  # fmt: skip
        self.w.need(code, "keys pin-operator", err)
        code, _out, err = self.kernel_cmd(
            "agents", "sponsor", "CEO", "--type", "strategic", "--days", "30", *self.pin
        )
        self.w.need(code, "agents sponsor", err)
        code, _out, err = self.kernel_cmd("agents", "check", "CEO")
        self.w.need(code, "agents check", err)
        self.start_and_stop()
        shown = self.show("operator_pinned", "agent_sponsored", "agent_registered")
        for needle in (
            "operator_pinned",
            "pilot-op",
            "agent_sponsored",
            "agent_registered",
        ):
            if needle not in shown:
                raise Fail(f"the log does not show {needle}")
        if "sponsor=pilot-op" not in shown:
            raise Fail("agent_registered does not show sponsor=pilot-op")
        return "the card checked, pilot-op pinned, CEO sponsored and registered with sponsor=pilot-op"

    def uc6(self):
        code, out, err = self.kernel_cmd(
            "agents", "suspend", "CEO", "--reason", "pilot drill", *self.pin
        )
        self.w.need(code, "agents suspend", err)
        code, out, err = self.kernel_cmd("agents", "check", "CEO")
        if code != 1 or "suspended" not in out + err:
            raise Fail("a suspended agent does not fail its check with suspended")
        self.start_and_stop()
        code, out, err = self.kernel_cmd("agents", "resume", "CEO", *self.pin)
        self.w.need(code, "agents resume", err)
        code, out, err = self.kernel_cmd("agents", "check", "CEO")
        self.w.need(code, "agents check after the resume", err)
        shown = self.show("agent_suspended", "agent_resumed")
        if " agent_suspended " not in shown or " agent_resumed " not in shown:
            raise Fail("the log does not hold the suspension and the resume")
        return (
            "CEO was suspended (check exits 1, suspended), then resumed (check exits 0)"
        )

    def uc7(self):
        code, out, err = self.kernel_cmd("audit", "verify")
        self.w.need(code, "audit verify", err)
        code, anchor, err = self.kernel_cmd("audit", "anchor")
        self.w.need(code, "audit anchor", err)
        anchor_file = self.base / "anchor.json"
        anchor_file.write_text(anchor)
        code, out, err = self.kernel_cmd(
            "audit", "verify", "--anchor", str(anchor_file)
        )
        self.w.need(code, "audit verify --anchor", err)
        if "matches the anchor" not in out:
            raise Fail("the check against the anchor does not say it matches")
        copy = self.base / "data-copy"
        shutil.copytree(self.data, copy, symlinks=True)
        log = copy / "sovereign" / "audit" / "sovereign_audit.log"
        log.write_text("\n".join(log.read_text().splitlines()[:-2]) + "\n")
        env = {**self.cmd_env, "NGARI_DATA_DIR": str(copy)}
        code, out, err = self.kernel_cmd(
            "audit", "--data-dir", str(copy), "verify", env=env
        )
        self.w.need(code, "audit verify of the cut copy", err)
        code, out, err = self.kernel_cmd(
            "audit",
            "--data-dir",
            str(copy),
            "verify",
            "--anchor",
            str(anchor_file),
            env=env,
        )
        if code != 1 or "the anchor recorded" not in out + err:
            raise Fail("the cut copy was not caught by the anchor")
        return "the log verifies; a copy with its last entries removed passes alone and fails against the anchor"

    def uc8(self):
        code, out, err = self.kernel_cmd("audit", "anchor", "--sign", *self.pin)
        self.w.need(code, "audit anchor --sign", err)
        signed = self.base / "anchor-signed.json"
        signed.write_text(out)
        code, out, err = self.kernel_cmd(
            "audit", "verify", "--anchor", str(signed),
            "--certificate", str(self.base / "operator.pem"),
        )  # fmt: skip
        self.w.need(code, "audit verify --certificate", err)
        if "signed by" not in out:
            raise Fail("the check does not name who signed")
        if " audit_anchor_signed " not in self.show("audit_anchor_signed"):
            raise Fail("the log has no audit_anchor_signed entry")
        return "the card signed an anchor and the check names the signer"

    def uc9(self):
        if shutil.which("openssl") is None:
            raise Skip("openssl is not installed")
        if not openssl_has_saltlen():
            raise Skip(
                "openssl before 3.2 has no -saltlen and writes an 8-byte salt, "
                "which models sign refuses"
            )
        folder = self.base / "models"
        folder.mkdir()
        passphrase = folder / "pass"
        self.w.secrets.add("walkthrough signing passphrase")
        passphrase.write_text("walkthrough signing passphrase\n")
        passphrase.chmod(0o600)
        model, changed = folder / "tiny.gguf", folder / "changed.gguf"
        model.write_bytes(MODEL_BYTES)
        changed.write_bytes(MODEL_BYTES + b"x")
        key, public = folder / "signer.key", folder / "signer.pub"
        made = subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ],
            capture_output=True,
            check=False,
            timeout=scaled(30),
        )
        wrapped = subprocess.run(
            ["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
             "-iter", "600000", "-saltlen", "16", "-passout", f"file:{passphrase}",
             "-out", str(key)],
            input=made.stdout,
            capture_output=True,
            check=False,
            timeout=scaled(60),
        )  # fmt: skip
        exported = subprocess.run(
            ["openssl", "pkey", "-in", str(key), "-passin", f"file:{passphrase}",
             "-pubout", "-out", str(public)],
            capture_output=True,
            check=False,
            timeout=scaled(30),
        )  # fmt: skip
        if made.returncode or wrapped.returncode or exported.returncode:
            raise Fail("openssl did not make the signing key")
        manifest = folder / "manifest.json"
        code, out, err = self.kernel_cmd(
            "models", "sign", "--key", str(key), "--passphrase-file", str(passphrase),
            "--out", str(manifest), "--model", f"tiny.gguf={model}",
        )  # fmt: skip
        self.w.need(code, "models sign", err)
        verify = ("models", "verify", "--key", str(public), "--manifest", str(manifest))
        code, out, err = self.kernel_cmd(*verify, "--model", f"tiny.gguf={model}")
        self.w.need(code, "models verify", err)
        if "manifest checks" not in out:
            raise Fail("models verify does not say the manifest checks")
        code, out, err = self.kernel_cmd(*verify, "--model", f"tiny.gguf={changed}")
        if code != 1 or "does not match the signed entry" not in out + err:
            raise Fail("a changed model file was not refused")
        code, out, err = self.kernel_cmd("models", "pin", "--key", str(public))
        self.w.need(code, "models pin", err)
        if "place the signed manifest at" not in out:
            raise Fail("models pin does not say where the manifest goes")
        code, out, err = self.kernel_cmd("models", "status")
        self.w.need(code, "models status", err)
        if '"enforced": true' not in out or '"key_pinned": true' not in out:
            raise Fail("models status does not show checking on")
        return "the manifest checks, a changed file is refused, the key is pinned and checking is on"

    def uc10(self):
        with self.w.run_kernel(None, self.data) as proc:
            if proc is None:
                raise Fail("the kernel did not record its start")
            code, out, err = self.kernel_cmd("posture", "--pid", str(proc.pid))
            if code not in (0, 1):
                raise Fail(
                    f"posture exited {code}: " + " ".join((out + err).split())[:100]
                )
            found = self.statuses(out)
            if found.get("air_gap") != "pass" or found.get("audit_log") != "pass":
                raise Fail("posture does not pass air_gap and audit_log")
            code, boms, err = self.kernel_cmd("aibom")
            self.w.need(code, "aibom", err)
            if "CEO" not in boms:
                raise Fail("the bill of materials does not list CEO")
        return "posture --pid passes air_gap and audit_log; aibom lists CEO with its sponsor"

    def uc11(self):
        with self.w.run_kernel({"NGARI_ENCRYPT_STATE": "1"}, self.data) as proc:
            if proc is None:
                raise Fail("the kernel did not record its start")
            code, out, _err = self.kernel_cmd("posture", "--pid", str(proc.pid))
            if code not in (0, 1):
                raise Fail(f"posture exited {code}")
            if self.statuses(out).get("agent_state_encryption") != "pass":
                raise Fail("posture does not pass agent_state_encryption")
        if " state_encrypted " not in self.show("state_encrypted"):
            raise Fail("the log has no state_encrypted entry for the plaintext state")
        return (
            "posture passes agent_state_encryption, and the state the earlier "
            "starts left in plaintext is recorded as encrypted"
        )

    def uc12(self):
        raise Skip("asks for passphrases at a terminal, which a script does not type")

    def uc13(self):
        if self.w.provider != "tpm2":
            raise Skip("needs a store with a keystore, and this run made a file store")
        copy = self.base / "keystore-copy"
        shutil.copytree(self.w.data, copy, symlinks=True)
        shutil.rmtree(copy / "sovereign" / "run", ignore_errors=True)
        env = self.w.env()
        env["NGARI_DATA_DIR"] = str(copy)
        for name in ("NGARI_GATEWAY", "NGARI_ENGINE_ADDRESS"):
            env.pop(name, None)
        code, out, err = self.kernel_cmd("keys", "rotate", env=env)
        self.w.need(code, "keys rotate", err)
        if (
            "new records key" not in out
            or "is read-only and still opens what it wrote" not in out
        ):
            raise Fail("keys rotate does not say the old key stays readable")
        code, out, err = self.kernel_cmd(
            "keys", "rotate", "--purpose", "audit", env=env
        )
        self.w.need(code, "keys rotate --purpose audit", err)
        code, out, err = self.kernel_cmd("keys", "status", env=env)
        self.w.need(code, "keys status", err)
        if '"state": "read-only"' not in out:
            raise Fail("keys status lists no read-only key")
        shown = self.show("keystore_change", data=copy, env=env)
        if "reason=rotated" not in shown or "reason=completed" not in shown:
            raise Fail("the log does not show the rotation")
        code, out, err = self.kernel_cmd("audit", "verify", env=env)
        self.w.need(code, "audit verify after the rotation", err)
        return "a copy of the store rotated its records and audit keys, and its log still verifies"


# -- the run -------------------------------------------------------------------------------------


def run(
    workdir, out=None, *, require_card=False, require_bwrap=False, require_tpm=False
):
    """Run every step in a new work directory and print a line for each.
    Returns the Report and writes walkthrough.json in the work directory."""
    walk = Walk(
        workdir,
        out or sys.stdout,
        require_card=require_card,
        require_bwrap=require_bwrap,
        require_tpm=require_tpm,
    )
    saved = dict(os.environ)
    for name in [n for n in os.environ if n.startswith("NGARI_")]:
        del os.environ[name]
    for name in ("SOFTHSM2_CONF", "TPM2TOOLS_TCTI"):
        os.environ.pop(name, None)
    # The card is a software token: no real reader is asked about, so a
    # reader that is plugged in on this machine is never sent a command.
    shim = walk.work / "no-reader"
    shim.mkdir(parents=True, exist_ok=True)
    (shim / "opensc-tool").write_text("#!/bin/sh\nexit 1\n")
    (shim / "opensc-tool").chmod(0o755)
    os.environ["PATH"] = f"{shim}{os.pathsep}{os.environ.get('PATH', '')}"
    walk.say(f"walkthrough in {walk.work}")
    try:
        if walk.step(1, walk.install).status == PASS:
            walk.step(2, walk.enrol)
            walk.step(3, walk.sponsor_agents, needs=(2,))
            walk.step(4, walk.start_gateway, needs=(3,))
            walk.step(5, walk.sandbox_run, needs=(4,))
            walk.step(6, walk.governance, needs=(4,))
            walk.step(7, walk.runaway, needs=(4,))
            walk.step(8, walk.verify_log)
            walk.step(9, walk.export)
            walk.step(10, walk.read_posture)
            walk.step(11, walk.pilot)
        else:
            walk.say("the install failed: the later steps are not run")
    finally:
        walk.stop_exporter()
        with contextlib.suppress(Exception):
            walk.stop_kernel()
        for held in (walk.receiver, walk.engine):
            if held is not None:
                with contextlib.suppress(Exception):
                    held.close()
        for name in ("pin", "pilot/models/pass"):
            (walk.work / name).unlink(missing_ok=True)
        os.environ.clear()
        os.environ.update(saved)
    report = Report(walk.results, walk.head())
    counts = {
        s: sum(1 for r in report.results if r.status == s) for s in (PASS, SKIP, FAIL)
    }
    walk.say(f"audit log head: {report.head or 'none'}")
    notes = completeness_notes(walk.degraded, report.results)
    walk.say(summary_line(counts, notes))
    summary = {
        "ok": report.ok,
        "complete": not (counts[SKIP] or counts[FAIL] or notes),
        "notes": notes,
        "audit_head": report.head,
        "steps": [r.as_dict() for r in report.results],
    }
    text = walk.scrub(json.dumps(summary, indent=2, sort_keys=True))
    (walk.work / "walkthrough.json").write_text(text + "\n")
    return report


def summary_line(counts: dict, notes: list) -> str:
    """The last line: the counts, what fell short, and whether the run
    covers the whole story."""
    return (
        f"{counts[PASS]} pass, {counts[SKIP]} skip, {counts[FAIL]} fail"
        + "".join(f"; {note}" for note in notes)
        + ("; the run is not complete" if counts[SKIP] or notes else "")
    )


def completeness_notes(degraded: list, results: list) -> list:
    """What makes a run that has no failure still short of the whole story: a
    step that ran on a weaker footing, and the use cases of step 11 that were
    skipped."""
    notes = list(degraded)
    cases = []
    for result in results:
        for case in result.details if result.step == 11 else []:
            found = re.match(r"use case (\d+),", case["name"])
            if found and case["status"] == SKIP:
                cases.append(int(found.group(1)))
    if cases:
        listed = ", ".join(str(n) for n in sorted(cases))
        notes.append(f"{len(cases)} use case(s) of step 11 skipped: {listed}")
    return notes


def default_workdir() -> Path:
    base = os.path.join("/var", "tmp")
    if not os.path.isdir(base):
        base = tempfile.gettempdir()
    return Path(tempfile.mkdtemp(prefix="ns-bos-walkthrough-", dir=base))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--workdir", help="a new or empty directory (default: a new one under /var/tmp)"
    )
    parser.add_argument(
        "--require-card", action="store_true", help="fail when SoftHSM is missing"
    )
    parser.add_argument(
        "--require-bwrap", action="store_true", help="fail when bubblewrap is missing"
    )
    parser.add_argument(
        "--require-tpm",
        action="store_true",
        help="fail when no software TPM can be made",
    )
    args = parser.parse_args(argv)
    workdir = Path(args.workdir) if args.workdir else default_workdir()
    if workdir.exists() and (not workdir.is_dir() or any(workdir.iterdir())):
        print(f"walkthrough: {workdir} is not an empty directory", file=sys.stderr)
        return 2
    report = run(
        workdir,
        sys.stdout,
        require_card=args.require_card,
        require_bwrap=args.require_bwrap,
        require_tpm=args.require_tpm,
    )
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
