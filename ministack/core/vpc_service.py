# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""One Docker exec per service request. No listener or shared stream IDs.

The trusted holder runs this same file with python -I. Its stdin carries
one HTTP request followed by one credit per response frame. The peer on
8080 controls HTTP bytes only, never the framing, target, or exec pipe.
"""
import json
import select
import signal
import socket
import struct
import sys
import time
from email.message import Message
from pathlib import Path

import h11

CHUNK = 65536
MAX_BODY = 100 * 1024 * 1024
HEADER_TIMEOUT = 900


def _forward(length, timeout, limit):
    source, output = sys.stdin.buffer.raw, sys.stdout.buffer

    credit = False

    def send(data):
        nonlocal credit
        if not credit and source.read(1) != b"W":
            raise EOFError
        credit = False
        output.write(struct.pack("!I", len(data)) + data)
        output.flush()

    signal.alarm(timeout + 2)
    with socket.socket() as peer:
        peer.settimeout(min(timeout, 30))
        try:
            peer.connect(("127.0.0.1", 8080))
        except ConnectionRefusedError:
            output.write(b"N")
            return
        output.write(b"R")
        output.flush()
        while length:
            data = source.read(min(length, CHUNK))
            if not data:
                return
            peer.sendall(data)
            length -= len(data)
        # A single POST response (or GET /ping) has no HTTP upgrade or
        # redirect semantics. Reject informational responses as well.
        parser = h11.Connection(h11.CLIENT, max_incomplete_event_size=32768)
        headers = False
        budget = 2 * limit + CHUNK
        while True:
            event = parser.next_event()
            if event is h11.NEED_DATA:
                # A closed exec pipe must also release a stalled peer. Read
                # one credit before waiting, so subsequent stdin readiness
                # signals cancellation, never another request.
                if not credit:
                    if source.read(1) != b"W":
                        return
                    credit = True
                ready, _, _ = select.select([source, peer], [], [], timeout)
                if source in ready or peer not in ready:
                    return
                data = peer.recv(8192 if not headers else CHUNK)
                budget -= len(data)
                if budget < 0:
                    return
                parser.receive_data(data)
            elif isinstance(event, h11.Response) and not headers:
                headers = True
                fields = {k.decode("ascii"): v.decode("latin1") for k, v in event.headers}
                if int(fields.get("content-length", "0")) > limit:
                    return
                send(json.dumps([event.status_code, fields]).encode())
            elif isinstance(event, h11.Data) and headers:
                if event.data:
                    send(event.data)
            elif isinstance(event, h11.EndOfMessage) and headers:
                send(b"")
                return
            else:
                return


class Response:
    def __init__(self, holder, path, body, headers, timeout, limit, *, on_socket=None):
        method = "GET" if body is None else "POST"
        payload = body or b""
        fields = {"Host": "127.0.0.1:8080", "Connection": "close",
                  "Content-Length": str(len(payload)), **headers}
        request = h11.Connection(h11.CLIENT).send(h11.Request(
            method=method, target=path, headers=[(k, v.encode("latin1")) for k, v in fields.items()]))
        self.remaining = limit
        self.deadline = time.monotonic() + timeout
        self.idle = HEADER_TIMEOUT if path == "/invocations" else timeout
        self.headers_by = min(self.deadline, time.monotonic() + self.idle)
        _, self.stream = holder.exec_run(
            ["python", "-I", "-c", Path(__file__).read_text(), str(len(request) + len(payload)),
             str(timeout), str(self.remaining)], user="65534:65534", stdin=True, socket=True, stderr=False)
        self.sock = getattr(self.stream, "_sock", self.stream)
        self.pending = 0
        try:
            if on_socket:
                on_socket(self.sock)
            ready = self._read(1)
            if ready == b"N":
                raise ConnectionRefusedError("Workload is not listening")
            if ready != b"R":
                raise OSError("Invalid holder response")
            self.sock.sendall(request)
            if payload:
                self.sock.sendall(payload)
            self.status, fields = json.loads(self._frame())
            self.headers = Message()
            for k, v in fields.items():
                if any(ord(c) < 32 and c != "\t" for c in v):
                    raise ValueError("Invalid response header")
                self.headers[k] = v
            self.headers_by = self.deadline
        except Exception:
            self.close()
            raise

    def _recv(self, size):
        remaining = self.headers_by - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Service request timed out")
        self.sock.settimeout(min(remaining, self.idle))
        data = self.sock.recv(size)
        if not data:
            raise OSError("Incomplete workload response")
        return data

    def _read(self, size):
        # The Docker non-TTY multiplex header is independent of our frames.
        result = bytearray()
        while len(result) < size:
            if not self.pending:
                header = bytearray()
                while len(header) < 8:
                    header.extend(self._recv(8 - len(header)))
                fd, self.pending = struct.unpack("!B3xI", header)
                if fd != 1 or not 0 < self.pending <= CHUNK + 4:
                    raise OSError("Invalid Docker frame")
            data = self._recv(min(size - len(result), self.pending))
            self.pending -= len(data)
            result.extend(data)
        return bytes(result)

    def _frame(self):
        self.sock.sendall(b"W")
        size, = struct.unpack("!I", self._read(4))
        if size > CHUNK:
            raise OSError("Invalid service frame")
        return self._read(size)

    def read1(self, size):
        chunk = self._frame()
        if len(chunk) > min(size, self.remaining):
            raise OSError("Workload response exceeded the size limit")
        self.remaining -= len(chunk)
        return chunk

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        getattr(self.stream, "_response", self.stream).close()


if __name__ == "__main__":
    _forward(*map(int, sys.argv[1:]))
