"""The only way out for the tools that visit hosts: a small SOCKS proxy that knows the places they may go to.

`names` tells them the right addresses, but that is not enough: with several hosts, katana 1.9.0 asks the system's DNS
servers as well as ours, and goes where those say. So they connect through this door (option -proxy). It opens to the
approved hosts and ports at the addresses that were checked, and to nothing else, whatever the tool believes.

It also keeps the agreed speed. The tools count requests, but not the connections that they try again.
"""
import contextlib
import ipaddress
import select
import socket
import socketserver
import struct
import threading
import time

REFUSED, FAILED, DONE = 2, 4, 0
SECONDS, IDLE = 10, 60
NAME, IPV4 = 3, 1


class Door:
    """with Door({name: [addresses]}, {(name, port)}, rate) as door: use door.address"""

    def __init__(self, table, places, rate=None):
        self._table = {name.lower(): [a for a in found if ipaddress.ip_address(a).version == 4] for name, found in table.items()}
        self._ways = {(name.lower(), port): self._table.get(name.lower(), []) for name, port in places}
        self._ways |= {(a, port): [a] for (_, port), found in list(self._ways.items()) for a in found}
        self._pause, self._next, self._lock = 1 / rate if rate else 0, 0, threading.Lock()

    def __enter__(self):
        door = self

        class Visitor(socketserver.BaseRequestHandler):
            def handle(self):
                with contextlib.suppress(OSError, struct.error, IndexError, UnicodeDecodeError):
                    door._visit(self.request)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads, block_on_close, request_queue_size = True, False, 128

        self._server = Server(("127.0.0.1", 0), Visitor)
        self.address = "socks5://127.0.0.1:{}".format(self._server.server_address[1])
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._server.shutdown()
        self._server.server_close()

    def _wait(self):
        """Until it is this connection's turn."""
        with self._lock:
            now = time.monotonic()
            turn = self._next = max(now, self._next + self._pause)
        time.sleep(max(0, turn - now))

    def _visit(self, inside):
        inside.settimeout(SECONDS)
        version, methods = _exactly(inside, 2)
        _exactly(inside, methods)
        if version != 5:
            return
        inside.sendall(b"\5\0")  # no password: only this container can ask
        _, command, _, kind = _exactly(inside, 4)
        if kind == IPV4:
            host = str(ipaddress.IPv4Address(_exactly(inside, 4)))
        elif kind == NAME:
            host = _exactly(inside, _exactly(inside, 1)[0]).decode("ascii").lower().rstrip(".")
        else:
            return _answer(inside, REFUSED)
        (port,) = struct.unpack(">H", _exactly(inside, 2))
        ways = self._ways.get((host, port)) if command == 1 else None
        if not ways:
            return _answer(inside, REFUSED)
        self._wait()
        try:
            outside = socket.create_connection((ways[0], port), SECONDS)
        except OSError:
            return _answer(inside, FAILED)
        with outside:
            _answer(inside, DONE)
            _carry(inside, outside)


def _exactly(connection, count):
    data = b""
    while len(data) < count:
        if not (more := connection.recv(count - len(data))):
            raise OSError("closed")
        data += more
    return data


def _answer(inside, code):
    inside.sendall(bytes((5, code, 0, IPV4)) + bytes(6))


def _carry(one, other):
    """Both ways, until one side ends or nothing happens for a while."""
    while ready := select.select([one, other], [], [], IDLE)[0]:
        for side in ready:
            if not (data := side.recv(65536)):
                return
            (other if side is one else one).sendall(data)
