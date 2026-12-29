"""The syslog receiver: every framing, a server that is away, and a queue that is full."""
from __future__ import annotations

import asyncio
import json
import socket

import httpx

from app import syslog


class Server:
    def __init__(self, status: int = 200) -> None:
        self.status, self.events, self.tokens = status, [], set()
        self.most = 10**9              # events it takes in one request

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.tokens.add(request.headers["authorization"])
        if self.status == 200:
            decoder, text, at, events = json.JSONDecoder(), request.content.decode(), 0, []
            while at < len(text):
                event, at = decoder.raw_decode(text, at)
                events.append(event)
            if len(events) > self.most:
                return httpx.Response(413)
            self.events += events
        return httpx.Response(self.status, json={"text": "x", "code": 0})


def forwarder(server: Server) -> syslog.Forwarder:
    return syslog.Forwarder("http://server/", "ipt_x", client=httpx.AsyncClient(transport=httpx.MockTransport(server)))


async def test_udp_and_every_tcp_framing(monkeypatch):
    server = Server()
    fwd = forwarder(server)
    udp, tcp = await syslog.listen(fwd, "127.0.0.1", 0)
    port = tcp.sockets[0].getsockname()[1]
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"<34>udp line\n", ("127.0.0.1", port))
    _, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"<34>one\n<34>two\r\n10 <34>three\n10 <34>a\nb cd" + b"2026-01-01 starts with a digit\n" + b"x" * 200_000 + b"\n<34>after\n<34>unfinished")
    await writer.drain()
    writer.close()
    for _ in range(100):
        await asyncio.sleep(0.02)
        if len(fwd.lines) >= 9:
            break
    assert await fwd.send()
    udp.close()
    tcp.close()
    got = [e["event"] for e in server.events]
    long = [line for line in got if line.startswith("xxx")]
    assert len(long) == 1 and len(long[0]) <= syslog.MAX_LINE
    assert sorted(set(got) - set(long)) == sorted(["<34>udp line", "<34>one", "<34>two", "<34>three", "<34>a\nb cd",
                                                   "2026-01-01 starts with a digit", "<34>after", "<34>unfinished"])
    assert server.events[0]["host"] == "127.0.0.1" and server.tokens == {"Splunk ipt_x"}


async def test_lines_wait_for_a_server_that_is_away(monkeypatch):
    server = Server(503)
    fwd = forwarder(server)
    for n in range(5):
        fwd.add(b"line %d" % n, "h")
    assert not await fwd.send() and len(fwd.lines) == 5
    server.status = 200
    assert await fwd.send() and not fwd.lines and [e["event"] for e in server.events] == [f"line {n}" for n in range(5)]


async def test_a_full_queue_lets_the_oldest_go_and_a_refused_batch_does_not_block(monkeypatch):
    fwd = forwarder(Server(400))
    fwd.add(b"line 0", "h")
    monkeypatch.setattr(syslog, "KEEP_BYTES", fwd.held * 3 + 8)
    for n in range(1, 5):
        fwd.add(b"line %d" % n, "h")
    assert fwd.lost == 2 and b"line 2" in fwd.lines[0] and fwd.held == sum(map(len, fwd.lines))
    assert await fwd.send() and not fwd.lines and fwd.lost == 5 and fwd.held == 0


async def test_long_lines_go_in_smaller_requests(monkeypatch):
    """A thousand long lines made a request the server refuses for its size, and were sent again for ever."""
    server = Server()
    fwd = forwarder(server)
    for n in range(1_200):
        fwd.add(b"%d " % n + b"\x01" * 20_000, "h")          # a control character takes six bytes in JSON
    sizes = []
    while fwd.lines:
        before = fwd.held
        assert await fwd.send()
        sizes.append(before - fwd.held)
    assert max(sizes) <= syslog.BATCH_BYTES and len(server.events) + fwd.lost == 1_200
    assert max(len(e["event"]) for e in server.events) <= syslog.MAX_LINE


async def test_a_batch_a_proxy_finds_too_large_is_halved_until_it_fits():
    server = Server()
    fwd = forwarder(server)
    for n in range(8):
        fwd.add(b"line %d" % n, "h")
    server.most = 3
    for _ in range(12):
        await fwd.send()
    assert not fwd.lines and not fwd.lost and [e["event"] for e in server.events] == [f"line {n}" for n in range(8)]


async def test_the_loop_sends_what_arrives(monkeypatch):
    monkeypatch.setattr(syslog, "EVERY", 0.01)
    server = Server()
    fwd = forwarder(server)
    task = asyncio.create_task(fwd.run())
    fwd.add(b"hello", "h")
    await asyncio.sleep(0.15)
    fwd.add(b"again", "h")
    await asyncio.sleep(0.15)
    task.cancel()
    assert [e["event"] for e in server.events] == ["hello", "again"]
