"""A fake inference engine for the gateway tests: a real server on a loopback
port that speaks the HTTP an engine speaks on its OpenAI-compatible paths (the
framing and the event stream of Ollama, which llama.cpp's server and vLLM
share), and that a test scripts to do what an engine does when it is slow,
hung, cut off, wrong or hostile.

The server is made of stdlib sockets and threads. It records each request
it is given and says when a connection ended."""

import json
import socket
import threading
import time

OLLAMA_DIGEST = "ab" * 32


def chunk_event(
    content=None,
    *,
    finish=None,
    role="assistant",
    tool_calls=None,
    model="llama3.1:8b",
    extra=None,
) -> dict:
    """One chat.completion.chunk as Ollama sends it."""
    delta = {"role": role}
    if content is not None:
        delta["content"] = content
    if tool_calls is not None:
        delta["tool_calls"] = tool_calls
    body = {
        "id": "chatcmpl-123", "object": "chat.completion.chunk", "created": 1700000000,
        "model": model, "system_fingerprint": "fp_ollama",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }  # fmt: skip
    body.update(extra or {})
    return body


def usage_event(prompt=12, output=5, model="llama3.1:8b") -> dict:
    return {
        "id": "chatcmpl-123", "object": "chat.completion.chunk", "created": 1700000000,
        "model": model, "system_fingerprint": "fp_ollama", "choices": [],
        "usage": {"prompt_tokens": prompt, "completion_tokens": output,
                  "total_tokens": prompt + output},
    }  # fmt: skip


def completion(
    content="Hello!",
    *,
    tool_calls=None,
    finish="stop",
    prompt=10,
    output=3,
    model="llama3.1:8b",
) -> dict:
    """A chat.completion as Ollama sends it."""
    message = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-123", "object": "chat.completion", "created": 1700000000,
        "model": model, "system_fingerprint": "fp_ollama",
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": output,
                  "total_tokens": prompt + output},
    }  # fmt: skip


def call(name="get_weather", arguments='{"city":"Paris"}', ident="call_abc", index=0):
    return {"id": ident, "index": index, "type": "function",
            "function": {"name": name, "arguments": arguments}}  # fmt: skip


def sse(obj) -> bytes:
    """One event as Ollama writes it: `data: ` and the JSON, a blank line."""
    text = obj if isinstance(obj, str) else json.dumps(obj, separators=(",", ":"))
    return f"data: {text}\n\n".encode()


class Seen:
    """A request the engine was given."""

    def __init__(self, method, path, headers, body):
        self.method, self.path, self.headers, self.body = method, path, headers, body

    def json(self):
        return json.loads(self.body)


class FakeEngine:
    """A server on 127.0.0.1 at a port the system gives. `script(engine, conn,
    seen)` is what an exchange does for a request to a chat or completion path;
    the default sends a whole chat completion. A model list is answered at
    `/api/tags` with the digest and size `models` gives."""

    def __init__(self, script=None, models=None, host="127.0.0.1"):
        self.script = script or either(reply_json(completion()), hello_stream())
        self.models = {"llama3.1:8b": (OLLAMA_DIGEST, 1)} if models is None else models
        self.tags = None  # the exact bytes of the model list, when a test sets them
        self.requests: list[Seen] = []
        self.ended = threading.Event()  # a connection ended while the script ran
        self.broke = []  # the exchanges that found their peer gone
        self.release = threading.Event()  # a script that waits for the test
        self._lock = threading.Lock()
        self._conns: list[socket.socket] = []
        self._sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, 0))
        self._sock.listen(16)
        self.host, self.port = host, self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with self._lock:
                self._conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            seen = self._read(conn)
            if seen is None:
                return
            with self._lock:
                self.requests.append(seen)
            if (
                seen.method == "GET"
                and seen.path == "/api/tags"
                and self.tags is not None
            ):
                body = self.tags
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + body
                )
            elif seen.method == "GET" and seen.path == "/api/tags":
                entries = [
                    {"name": name, "model": name, "size": size, "digest": digest,
                     "modified_at": "2026-01-01T00:00:00Z"}
                    for name, (digest, size) in self.models.items()
                ]  # fmt: skip
                body = json.dumps({"models": entries}).encode()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8"
                    b"\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + body
                )
            else:
                self.script(self, conn, seen)
        except OSError:
            self.broke.append(1)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _read(conn):
        data = b""
        conn.settimeout(10)
        while b"\r\n\r\n" not in data:
            piece = conn.recv(65536)
            if not piece:
                return None
            data += piece
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        while len(rest) < length:
            piece = conn.recv(65536)
            if not piece:
                break
            rest += piece
        conn.settimeout(None)
        return Seen(method, path, headers, rest[:length])

    def peer_gone(self, conn, seconds=3.0) -> bool:
        """Whether the peer closes the connection within seconds."""
        end = time.monotonic() + seconds
        conn.settimeout(0.1)
        while time.monotonic() < end:
            try:
                if conn.recv(1) == b"":
                    self.ended.set()
                    return True
            except TimeoutError:
                continue
            except OSError:
                self.ended.set()
                return True
        return False

    def close(self):
        self._stop = True
        self.release.set()
        try:
            # A thread waiting in accept keeps a closed socket listening.
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass


# -- scripts: what an exchange does ----------------------------------------------


def head_json(length):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        + str(length).encode()
        + b"\r\n\r\n"
    )


STREAM_HEAD = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
    b"Cache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n"
)


def frame(data: bytes) -> bytes:
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


def reply_json(obj, status=b"200 OK"):
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()

    def script(engine, conn, seen):
        conn.sendall(
            b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        )

    return script


def reply_stream(events, *, done=True, end=True):
    """Send the events (dicts or strings or raw bytes) as chunked server-sent
    events, then [DONE] and the end of the body."""

    def script(engine, conn, seen):
        conn.sendall(STREAM_HEAD)
        for event in events:
            raw = event if isinstance(event, bytes) else sse(event)
            conn.sendall(frame(raw))
        if done:
            conn.sendall(frame(sse("[DONE]")))
        if end:
            conn.sendall(b"0\r\n\r\n")

    return script


def either(whole, streamed):
    """A script that answers a request that streams with `streamed` and any
    other with `whole`."""

    def script(engine, conn, seen):
        try:
            wants = seen.json().get("stream")
        except ValueError:
            wants = False
        return (streamed if wants else whole)(engine, conn, seen)

    return script


def hello_stream():
    return reply_stream(
        [
            chunk_event("Hel"),
            chunk_event("lo"),
            chunk_event("", finish="stop"),
            usage_event(),
        ]
    )
