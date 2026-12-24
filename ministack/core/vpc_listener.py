# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Executed with python -I in the VPC namespace. Only accept and reply.

Each direction starts with four data credits. W returns one credit after
draining a D frame to the next socket. Control and DNS never need credits.
"""
import asyncio
import itertools
import os
import socket
import struct
import sys
from collections import Counter

CHUNK = 65536
WINDOW = 4
IDLE = 120
RUNTIME_CONNECTIONS = 8


class Stream:
    def __init__(self):
        self.credit = asyncio.BoundedSemaphore(WINDOW)
        self.queue = asyncio.Queue(WINDOW + 1)  # plus the ordered close

    def receive(self, op, data):
        if op == b"W":
            self.credit.release()
        else:
            self.queue.put_nowait(data)


async def listen(resolver, reader, output):
    # Without a resolver this exec serves one Lambda environment. Its
    # connection frames contain no address, and /next can wait indefinitely.
    runtime = resolver is None
    streams, pending = {}, {}
    connections, queries = Counter(), Counter()
    numbers = itertools.count(1)
    loop = asyncio.get_running_loop()

    def send(op, number=0, data=b""):
        output.write(struct.pack("!cII", op, number, len(data)) + data)

    async def accept(reader, writer):
        src = writer.get_extra_info("peername")[0]
        if len(streams) >= (RUNTIME_CONNECTIONS if runtime else 256) or connections[src] >= 64:
            writer.close()
            return
        number = next(numbers)
        stream = streams[number] = Stream()
        connections[src] += 1

        # Time out inactivity in both directions. A long download may have
        # no client bytes after the request, yet keep making write progress.
        progress = loop.time()
        owner = asyncio.current_task()

        def expire():
            nonlocal timer
            remaining = progress + IDLE - loop.time()
            if remaining > 0:
                timer = loop.call_later(remaining, expire)
            else:
                writer.transport.abort()
                owner.cancel()

        async def upload():
            nonlocal progress
            while True:
                await stream.credit.acquire()
                data = await reader.read(CHUNK)
                if not data:
                    send(b"F", number)
                    return
                progress = loop.time()
                send(b"D", number, data)
                await output.drain()

        if runtime:
            send(b"C", number)
            timer = None
        else:
            dst, port = writer.get_extra_info("sockname")
            send(b"C", number, struct.pack("!4s4sH", socket.inet_aton(src), socket.inet_aton(dst), port))
            timer = loop.call_later(IDLE, expire)
        task = asyncio.create_task(upload())

        def failed(job):
            if not job.cancelled() and job.exception():
                writer.transport.abort()
                owner.cancel()

        task.add_done_callback(failed)
        try:
            while data := await stream.queue.get():
                writer.write(data)
                await writer.drain()
                progress = loop.time()
                send(b"W", number)
                await output.drain()
        except OSError:
            writer.transport.abort()
        finally:
            if timer:
                timer.cancel()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            streams.pop(number)
            connections[src] -= 1
            if not connections[src]:
                del connections[src]
            writer.close()
            send(b"X", number)

    def finish(number):
        transport, peer, timer = pending.pop(number)
        timer.cancel()
        queries[peer[0]] -= 1
        if not queries[peer[0]]:
            del queries[peer[0]]
        return transport, peer

    class DNS(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, peer):
            # UDP cannot await drain. Bound writes even if pending replies
            # expire while the exec pipe is unavailable.
            if output.transport.get_write_buffer_size() > 2 * 1024 * 1024:
                return
            if 12 <= len(data) <= 4096 and len(pending) < 512 and queries[peer[0]] < 128:
                number = next(numbers)
                queries[peer[0]] += 1
                pending[number] = self.transport, peer, loop.call_later(5, finish, number)
                send(b"U", number, data)

    if runtime:
        servers = [await asyncio.start_server(accept, "127.0.0.1", 9001)]
    else:
        servers = [await asyncio.start_server(accept, "0.0.0.0", port) for port in (80, 443)]
        for address in (resolver, "169.254.169.253"):
            servers.append(await asyncio.start_server(accept, address, 53))
            await loop.create_datagram_endpoint(DNS, local_addr=(address, 53))
    send(b"R")
    while True:
        op, number, size = struct.unpack("!cII", await reader.readexactly(9))
        data = await reader.readexactly(size)
        if op == b"U":
            if number in pending:
                transport, peer = finish(number)
                if data:
                    transport.sendto(data, peer)
        elif stream := streams.get(number):
            stream.receive(op, data)


async def main(resolver):
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    transport, protocol = await loop.connect_write_pipe(asyncio.streams.FlowControlMixin, sys.stdout.buffer)
    await listen(resolver, reader, asyncio.StreamWriter(transport, protocol, None, loop))


if __name__ == "__main__":
    if os.getuid() == 0:
        raise RuntimeError("Requires an unprivileged user")
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else None))
