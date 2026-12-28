"""A tiny DNS server for the tools: it knows the names this scan may visit, at the addresses that were checked.

A tool that asks the real DNS again could be led anywhere: a name can point somewhere else a second later, and a crawler
follows links to other hosts. So the tools ask here (option -r).

A name that nobody approved leads to an address where nothing listens. "No such name" would be the honest answer, but
then katana 1.9.0 and tlsx 1.5.0 ask the system's DNS server instead, and visit what it says.

This gives the tools the right answers. What keeps them inside is `door`.
"""
import ipaddress
import socket
import struct
import threading

NOWHERE = "127.255.255.254"  # this container itself, so no packet leaves it
A, IN, SECONDS = 1, 1, 60
MOST = 20  # addresses in one answer, so that it fits into one packet


class Pinned:
    """with Pinned({name: [addresses]}) as server: use server.address"""

    def __init__(self, table):
        self._table = {name.lower().rstrip("."): [a for a in map(ipaddress.ip_address, found) if a.version == 4][:MOST]
                       for name, found in table.items()}

    def __enter__(self):
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self.address = "127.0.0.1:{}".format(self._socket.getsockname()[1])
        threading.Thread(target=self._serve, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._socket.close()

    def _serve(self):
        while True:
            try:
                question, sender = self._socket.recvfrom(4096)
            except OSError:
                return  # closed
            try:
                if answer := self._answer(question):
                    self._socket.sendto(answer, sender)
            except (IndexError, struct.error, UnicodeDecodeError, OSError):
                continue  # not a question

    def _answer(self, question):
        if len(question) < 17 or question[2] & 0x80 or question[4:6] != b"\0\1":
            return None
        labels, at = [], 12
        while length := question[at]:
            if length > 63 or at + length >= len(question):
                return None
            labels.append(question[at + 1:at + 1 + length].decode("ascii"))
            at += length + 1
        kind, group = struct.unpack(">HH", question[at + 1:at + 5])
        found = self._table.get(".".join(labels).lower()) or [ipaddress.ip_address(NOWHERE)]
        found = found if (kind, group) == (A, IN) else []  # the scanner's network has no IPv6
        head = question[:2] + struct.pack(">HHHHH", 0x8180, 1, len(found), 0, 0)
        return head + question[12:at + 5] + b"".join(
            b"\xc0\x0c" + struct.pack(">HHIH", A, IN, SECONDS, 4) + address.packed for address in found)
