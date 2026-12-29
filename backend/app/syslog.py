"""A syslog receiver: firewalls, routers and rsyslog speak syslog and nothing else.

    python -m app.cli syslog        SYSLOG_URL, SYSLOG_TOKEN (an `ingest` API token), SYSLOG_PORT

Takes UDP and TCP on one port (RFC 3164 and RFC 5424, a line each or octet-counted) and passes the
lines on in batches to the server's collector, the way any other sender does, with the token of the
workspace they are for. It keeps what it cannot send yet, up to a limit, and says when it had to let
lines go. Syslog has no password and no encryption: listen on an inner network, or behind a VPN.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections import deque
from itertools import islice

import httpx

logger = logging.getLogger("intelpulse.syslog")

MAX_LINE = 8_192          # as much of a line as the server keeps
BATCH = 1_000
BATCH_BYTES = 3_000_000   # under the 5 MB the server takes in one request
KEEP_BYTES = 64_000_000   # held while the server is away
EVERY = 1.0               # seconds a line waits, at most, for others to share its request
IDLE = 600                # seconds a silent TCP sender keeps its connection
CONNECTIONS = 500


class Forwarder:
    """A bounded queue of lines, sent on in order."""

    def __init__(self, url: str, token: str, *, client: httpx.AsyncClient | None = None) -> None:
        self.url = url.rstrip("/") + "/services/collector/event"
        self.client = client or httpx.AsyncClient(timeout=30)
        self.headers = {"Authorization": f"Splunk {token}"}
        self.lines: deque[bytes] = deque()
        self.held = 0
        self.most = BATCH
        self.lost = 0
        self.sent = 0
        self.ready = asyncio.Event()

    def add(self, line: bytes, sender: str) -> None:
        text = line[:MAX_LINE].decode("utf-8", "replace").strip("\r\n\x00 ")
        if not text:
            return
        made = json.dumps({"event": text, "host": sender, "time": round(time.time(), 3)}, ensure_ascii=False).encode("utf-8", "replace")
        self.lines.append(made)
        self.held += len(made)
        while self.held > KEEP_BYTES:
            self._drop()                  # the newest matter more than the oldest
            self.lost += 1
        self.ready.set()

    def _drop(self) -> None:
        self.held -= len(self.lines.popleft())

    async def send(self) -> bool:
        """One batch; False when the server did not take it, which leaves it queued."""
        batch, size = [], 0
        for line in islice(self.lines, self.most):
            size += len(line)
            if batch and size > BATCH_BYTES:
                break
            batch.append(line)
        if not batch:
            return True
        try:
            answer = await self.client.post(self.url, content=b"".join(batch), headers=self.headers)
        except httpx.HTTPError as exc:
            logger.warning("the server cannot be reached (%s): %d lines waiting", type(exc).__name__, len(self.lines))
            return False
        if answer.status_code == 413 and len(batch) > 1:      # a proxy in front of it may take less than it does
            self.most = len(batch) // 2
            return True
        if answer.status_code >= 400 and answer.status_code not in (400, 413):
            logger.warning("the server answered %d: %s", answer.status_code, answer.text[:200])
            return False
        self.most = BATCH
        if answer.status_code >= 400:     # it will never take these: keeping them would stop everything behind them
            logger.error("the server refused %d lines: %s", len(batch), answer.text[:200])
            self.lost += len(batch)
        else:
            self.sent += len(batch)
        for line in batch:
            if self.lines and self.lines[0] is line:      # unless the queue filled up meanwhile and let it go
                self._drop()
        return True

    async def run(self) -> None:
        wait = EVERY
        while True:
            await self.ready.wait()
            await asyncio.sleep(wait)
            ok = await self.send()
            wait = 0 if ok and (len(self.lines) >= BATCH or self.held > BATCH_BYTES or self.most < BATCH) else EVERY if ok else min(max(wait, EVERY) * 2, 60)
            if self.lost:
                logger.warning("%d lines were lost: the queue was full or the server refused them", self.lost)
                self.lost = 0
            if not self.lines:
                self.ready.clear()


class _Datagrams(asyncio.DatagramProtocol):
    def __init__(self, forwarder: Forwarder) -> None:
        self.forwarder = forwarder

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.forwarder.add(data, addr[0])


_FRAME = re.compile(rb"([1-9][0-9]{0,4}) (?=<|\Z)")


async def read_stream(reader: asyncio.StreamReader, forwarder: Forwarder, sender: str) -> None:
    """Lines, or RFC 6587 frames (`57 <34>1 …`), whichever each message is."""
    held, skipping = b"", False
    while True:
        data = await asyncio.wait_for(reader.read(65_536), IDLE)
        held += data
        while held:
            if skipping:                                  # the rest of a line that was too long
                _, newline, held = held.partition(b"\n")
                skipping = not newline
                continue
            frame = _FRAME.match(held)
            if frame:
                end = frame.end() + int(frame[1])
                if len(held) < end and data:
                    break
                forwarder.add(held[frame.end():end], sender)
                held = held[end:]
                continue
            line, newline, rest = held.partition(b"\n")
            if newline:
                forwarder.add(line, sender)
                held = rest
                continue
            if len(held) > MAX_LINE:
                forwarder.add(held, sender)
                held, skipping = b"", True
            break
        if not data:
            forwarder.add(held, sender)
            return


async def listen(forwarder: Forwarder, host: str, port: int) -> tuple[asyncio.DatagramTransport, asyncio.Server]:
    slots = asyncio.Semaphore(CONNECTIONS)

    async def connected(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if slots.locked():
                return
            async with slots:
                await read_stream(reader, forwarder, writer.get_extra_info("peername")[0])
        except (TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(connected, host, port)
    port = server.sockets[0].getsockname()[1]
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: _Datagrams(forwarder), local_addr=(host, port))
    return transport, server


async def serve(url: str, token: str, host: str, port: int) -> None:
    forwarder = Forwarder(url, token)
    transport, server = await listen(forwarder, host, port)
    logger.info("syslog on %s:%d, UDP and TCP, for %s", host, port, url)
    try:
        await forwarder.run()
    finally:
        transport.close()
        server.close()
        await forwarder.client.aclose()
