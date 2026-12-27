"""The connection layer: a plain asyncio protocol on the listener that checks
each connection before the TLS handshake starts, then starts TLS on it and hands
the TLS transport to uvicorn's HTTP/1.1 protocol.

A connection is refused, before the handshake, when its source is not one the
signed settings serve, the source holds too many connections or opened too many
in a short time, 32 handshakes are already pending, or 64 connections are
open. A handshake that does not finish in its time is dropped. After the
handshake the protocol and suite are checked again against the approved set.
For an accepted connection the protocol puts the client certificate, TLS
version, suite and the connection's age in the scope's `tls` extension;
nothing a client sends can set that. A request head must finish within a
deadline, and the first bytes of the next one start it again.
"""

import asyncio
import hashlib
import ssl
import time

from uvicorn.protocols.http.h11_impl import H11Protocol

from . import guard, tls


def make_protocol(web, handshake_seconds: float):
    """A protocol class bound to the console's shared state `web`. The class
    is what uvicorn builds for each accepted connection; the TLS context is
    read from `web.context` when a handshake starts, so a change of trust
    applies to the next connection."""

    class Http(H11Protocol):
        attached = False
        buffered_data: tuple = ()
        head_timer = None
        age_timer = None

        def attach(self, transport, ssl_object, source, release):
            """Take the TLS transport once its handshake is done."""
            der = tls.peer_der(ssl_object)
            info = {
                "cert_der": der,
                "cert_sha256": hashlib.sha256(der).hexdigest() if der else None,
                "version": ssl_object.version(),
                "cipher": ssl_object.cipher()[0],
                "born": time.monotonic(),
            }
            self.release = release
            super().connection_made(transport)
            inner = self.app

            async def bound(scope, receive, send):
                self.request_started()
                scope.setdefault("extensions", {})["tls"] = info
                await inner(scope, receive, send)

            self.app = bound
            self.attached = True
            web.open.add(self)
            web.stats["connections"] += 1
            self.age_timer = self.loop.call_later(
                guard.CONNECTION_HARD_SECONDS, transport.close
            )
            self.arm_head()
            held, self.buffered_data = self.buffered_data, ()
            for data in held:
                self.data_received(data)

        def arm_head(self):
            if self.head_timer is None:
                self.head_timer = self.loop.call_later(
                    min(10.0, web.request_seconds), self.head_late
                )

        def request_started(self):
            if self.head_timer is not None:
                self.head_timer.cancel()
                self.head_timer = None

        def head_late(self):
            self.head_timer = None
            web.stats["slow_heads"] += 1
            self.transport.abort()

        def data_received(self, data):
            if not self.attached:
                self.buffered_data = (*self.buffered_data, data)
                return
            self.arm_head()
            super().data_received(data)

        def connection_lost(self, exc):
            if not self.attached:
                return
            self.attached = False
            web.open.discard(self)
            for timer in (self.age_timer, self.head_timer):
                if timer is not None:
                    timer.cancel()
            self.release()
            super().connection_lost(exc)

    class Gate(asyncio.Protocol):
        """The listener's protocol: checks, then the TLS handshake."""

        def __init__(self, config, server_state, app_state, _loop=None):
            self.loop = _loop or asyncio.get_event_loop()
            self.parts = (config, server_state, app_state)
            self.http = None
            self.source = ""
            self.released = True
            self.transport = None
            self.first_timer = None
            self.fd = -1

        def refuse(self, transport):
            web.stats["refused_connections"] += 1
            transport.abort()

        def release(self):
            if not self.released:
                self.released = True
                web.sources[self.source] -= 1
                if web.sources[self.source] <= 0:
                    del web.sources[self.source]

        def connection_made(self, transport):
            # Nothing is read until the checks are done and TLS starts.
            transport.pause_reading()
            peer = transport.get_extra_info("peername")
            address = peer[0] if peer else ""
            source = tls.source_key(address)
            if (
                not tls.source_allowed(address, web.allow)
                or len(web.open) + len(web.pending) >= guard.MAX_CONNECTIONS
                or len(web.pending) >= guard.MAX_PENDING
                or sum(1 for gate in web.pending if gate.source == source)
                >= guard.MAX_PENDING_PER_SOURCE
                or web.sources.get(source, 0) >= guard.MAX_PER_SOURCE
                or not web.limits.connections.allow(("connection", source))
            ):
                self.refuse(transport)
                return
            config, server_state, app_state = self.parts
            self.http = Http(
                config=config,
                server_state=server_state,
                app_state=app_state,
                _loop=self.loop,
            )
            self.source, self.released = source, False
            web.sources[source] = web.sources.get(source, 0) + 1
            self.transport = transport
            web.pending.add(self)
            self.fd = transport.get_extra_info("socket").fileno()
            # The transport adds its own reader right after this call (on
            # Python 3.10 even while paused), so the first-byte watch is set
            # up after that.
            self.loop.call_soon(self.arm)

        def arm(self):
            """Watch for the first byte, in place of the transport's reader.
            The loop's own add_reader refuses a descriptor that a transport
            holds, so the calls the transport itself uses are made; they are
            the selector loop's, so uvloop and the proactor loop are not
            supported (the lock holds no uvloop)."""
            if self.transport.is_closing():
                return
            self.loop._remove_reader(self.fd)
            self.loop._add_reader(self.fd, self.readable)
            self.first_timer = self.loop.call_later(
                guard.FIRST_BYTE_SECONDS, self.silent
            )

        def stop_waiting(self):
            """Stop watching for the first byte."""
            if self.first_timer is not None:
                self.first_timer.cancel()
                self.first_timer = None
                self.loop._remove_reader(self.fd)

        def readable(self):
            # A byte is waiting in the kernel: the handshake can start. It is
            # not read here; start_tls reads it.
            self.stop_waiting()
            self.task = self.loop.create_task(self.upgrade(self.transport))

        def silent(self):
            self.first_timer = None
            self.loop._remove_reader(self.fd)
            web.pending.discard(self)
            self.refuse(self.transport)

        def data_received(self, data):
            # Reading is paused until TLS starts, so nothing should arrive
            # here; a byte that does would be lost to the handshake, so the
            # connection is dropped instead.
            self.refuse(self.transport)

        async def upgrade(self, transport):
            try:
                # The transport was paused in connection_made, which on some
                # Python versions leaves start_tls's own pause with no effect;
                # reading is resumed and start_tls pauses it again in the same
                # step, before any byte can be read.
                transport.resume_reading()
                secure = await self.loop.start_tls(
                    transport,
                    self.http,
                    web.context,
                    server_side=True,
                    ssl_handshake_timeout=handshake_seconds,
                )
            except (ssl.SSLError, OSError, asyncio.TimeoutError):
                self.release()
                return
            finally:
                web.pending.discard(self)
            if secure is None:
                # The listener is closing: the handshake was cut off.
                self.release()
                return
            ssl_object = secure.get_extra_info("ssl_object")
            if not tls.connection_ok(ssl_object):
                web.stats["refused_connections"] += 1
                self.release()
                secure.abort()
                return
            self.http.attach(secure, ssl_object, self.source, self.release)

        def connection_lost(self, exc):
            # Only before TLS starts: afterwards the transport's protocol is
            # the TLS layer and then the HTTP protocol.
            if self.http is not None and self.http.attached:
                return
            self.stop_waiting()
            web.pending.discard(self)
            self.release()

    return Gate
