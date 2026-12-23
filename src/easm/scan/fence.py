"""The first program in the scanner container: close the way to our own network, then start the real one.

A Docker network of its own is not enough. Docker lets containers of other networks reach ports that are published,
which the database and the web service do, and the host is one hop away. The gate keeps BBOT away from private
addresses, but a tool that a hostile server has taken over would not ask the gate. So the kernel refuses them:

1. Every address that is not public becomes unreachable, and so do the neighbours and the host. Only the way
   through the gateway to the internet stays. A network without a gateway (tests/lab.sh) keeps its neighbours.
2. Routes alone are not enough: a socket that is bound to the network card (SO_BINDTODEVICE, which needs no rights)
   ignores a refusal and takes the address for a neighbour. So a packet filter drops the same addresses.
3. The rights to change that are given up for good, by this process and by all that it starts.

Any problem ends the container: no fence, no scan. A program with a raw socket writes its own packets, past the first
filter. Only `full` scans have that right, see runner. A second filter at the card holds it back too, if the kernel has
one there (Linux 5.16 and newer).
"""
import ipaddress
import os
import socket
import struct
import sys
from pathlib import Path

from ..recon.scope import FORBIDDEN

NEW, DELETE = 24, 25  # RTM_NEWROUTE, RTM_DELROUTE
REQUEST_ACK, CREATE_REPLACE = 0x5, 0x500
MAIN, STATIC = 254, 4
UNICAST, UNREACHABLE, ANY_SCOPE, ONLINK = 1, 7, 255, 4
DST, OIF, GATEWAY = 1, 4, 5
KEPT = "+net_raw,+setpcap,+setgid"  # masscan's socket, and the rights to give that and the spool's group up


def change(link, action, network, kind=UNREACHABLE, gateway=None, device=None):
    """One change of the routing table, or OSError."""
    def attribute(number, data):
        return struct.pack("HH", 4 + len(data), number) + data

    new = action == NEW
    scope, flags = (0 if new else ANY_SCOPE), (ONLINK if gateway else 0)
    body = struct.pack("BBBBBBBBI", socket.AF_INET, network.prefixlen, 0, 0, MAIN, STATIC if new else 0, scope,
                       kind if new else 0, flags)
    if network.prefixlen:
        body += attribute(DST, network.network_address.packed)
    if gateway:
        body += attribute(GATEWAY, gateway.packed)
    if device:
        body += attribute(OIF, struct.pack("I", socket.if_nametoindex(device)))
    head = struct.pack("IHHII", 16 + len(body), action, REQUEST_ACK | (CREATE_REPLACE if new else 0), 1, 0)
    link.send(head + body)
    error = -struct.unpack_from("i", link.recv(65536), 16)[0]
    if error:
        raise OSError(error, f"{network}: {os.strerror(error)}")


# The packet filter, in the words of nf_tables (linux/netfilter/nf_tables.h)
NETFILTER, SUBSYSTEM = 12, 10
BATCH_BEGIN, BATCH_END, NEW_TABLE, NEW_CHAIN, NEW_RULE = 0x10, 0x11, 0xA00, 0xA03, 0xA06
CREATE_APPEND = 0xC00
IPV4, NETDEV = 2, 5  # families
DROP, ACCEPT = 0, 1
LINK_HEADER, IP_HEADER = 0, 1
EQUAL, NOT_EQUAL = 0, 1
ETHERTYPE_IPV4, ETHERTYPE_ARP = b"\x08\x00", b"\x08\x06"
LOOPBACK = struct.pack("I", 1)  # the number of `lo` in every network namespace


def _attribute(number, data):
    if isinstance(data, list):
        number, data = number | 0x8000, b"".join(data)
    elif isinstance(data, str):
        data = data.encode() + b"\0"
    elif isinstance(data, int):
        data = struct.pack(">I", data)
    return struct.pack("HH", 4 + len(data), number) + data + b"\0" * (-len(data) % 4)


def _expression(name, *attributes):
    return _attribute(1, [_attribute(1, name), _attribute(2, list(attributes))])


def _header(base, offset, length):
    return _expression("payload", _attribute(1, 1), _attribute(2, base), _attribute(3, offset), _attribute(4, length))


def _compare(value, operator=EQUAL):
    return _expression("cmp", _attribute(1, 1), _attribute(2, operator), _attribute(3, [_attribute(1, value)]))


def _verdict(code):
    return _expression("immediate", _attribute(1, 0), _attribute(2, [_attribute(2, [_attribute(1, code)])]))


def _to(network, verdict):
    """The rule for packets to this network."""
    mask = _expression("bitwise", _attribute(1, 1), _attribute(2, 1), _attribute(3, 4),
                       _attribute(4, [_attribute(1, network.netmask.packed)]), _attribute(5, [_attribute(1, bytes(4))]))
    return [_header(IP_HEADER, 16, 4), mask, _compare(network.network_address.packed), _verdict(verdict)]


def drop(link, family, hook, first, neighbours, device=None):
    """Add a filter for outgoing packets, or OSError. `first`: rules before those about addresses."""
    where = [_attribute(1, hook), _attribute(2, 0), *([_attribute(3, device)] if device else [])]
    rules = [*first, *(_to(network, ACCEPT) for network in neighbours),
             *(_to(network, DROP) for network in FORBIDDEN if network.version == 4)]
    changes = [
        (NEW_TABLE, [_attribute(1, "fence")]),
        (NEW_CHAIN, [_attribute(1, "fence"), _attribute(3, "out"), _attribute(4, where), _attribute(5, ACCEPT),
                     _attribute(7, "filter")]),
        *((NEW_RULE, [_attribute(1, "fence"), _attribute(2, "out"), _attribute(4, rule)]) for rule in rules)]

    def message(kind, flags, number, body):
        about = struct.pack(">BBH", family if body else 0, 0, 0 if body else SUBSYSTEM)
        return struct.pack("IHHII", 20 + len(body), kind, flags, number, 0) + about + body

    last = len(changes) + 1
    link.send(message(BATCH_BEGIN, 1, 0, b"") + b"".join(
        message(kind, REQUEST_ACK | CREATE_APPEND, number, b"".join(body))
        for number, (kind, body) in enumerate(changes, 1)) + message(BATCH_END, 1, last, b""))
    waiting = set(range(1, last))
    while waiting:  # one answer for each change. After any error, the kernel has made none of them
        answer = link.recv(65536)
        while answer:
            length, _, _, number, _, error = struct.unpack_from("IHHIIi", answer)
            if error:
                raise OSError(-error, f"packet filter: {os.strerror(-error)}")
            waiting.discard(number)
            answer = answer[(length + 3) & ~3:]


def _filter(neighbours, devices):
    lo = [_expression("meta", _attribute(1, 1), _attribute(2, 5)), _compare(LOOPBACK), _verdict(ACCEPT)]
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETFILTER) as link:
        link.settimeout(10)
        drop(link, IPV4, 3, [lo], neighbours)  # LOCAL_OUT
    kind = _header(LINK_HEADER, 12, 2)
    first = [[kind, _compare(ETHERTYPE_ARP), _verdict(ACCEPT)],
             [kind, _compare(ETHERTYPE_IPV4, NOT_EQUAL), _verdict(DROP)]]
    try:
        for number, device in enumerate(sorted(devices)):
            if number:
                raise OSError("more than one network card")
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETFILTER) as link:
                link.settimeout(10)
                drop(link, NETDEV, 1, first, neighbours, device)  # EGRESS
    except OSError as problem:
        print(f"no filter at the network card, so nothing holds back the raw sockets of `full` scans: {problem}",
              flush=True)


def routes(text):
    """[(device, network, gateway or None)] from /proc/net/route."""
    def address(word):
        return ipaddress.IPv4Address(struct.pack("<I", int(word, 16)))

    rows = [line.split() for line in text.splitlines()[1:]]
    return [(r[0], ipaddress.IPv4Network(f"{address(r[1])}/{address(r[7])}"), address(r[2]) if int(r[2], 16) else None)
            for r in rows if int(r[3], 16) & 1 and not int(r[3], 16) & 0x200]  # up, and not a refusal


def close(proc=Path("/proc/net")):
    v6 = proc / "if_inet6"
    if v6.exists() and any(line.split()[-1] != "lo" for line in v6.read_text().splitlines()):
        sys.exit("the scanner's network has IPv6, which the fence does not cover. Turn it off for that network")
    found = routes((proc / "route").read_text())
    ways_out = [(device, gateway) for device, network, gateway in found if gateway and not network.prefixlen]
    neighbours = [] if ways_out else [network for _, network, _ in found]
    _filter(neighbours, {device for device, *_ in found})
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as link:
        for network in FORBIDDEN:
            # 0.0.0.0/8 leads nowhere anyway, and masscan would take its entry for the default route.
            if network.version == 4 and int(network.network_address):
                change(link, NEW, network)
        if not ways_out:
            return
        for device, gateway in ways_out:
            change(link, NEW, ipaddress.IPv4Network("0.0.0.0/0"), UNICAST, gateway, device)
        for device, network, _ in found:
            if network.prefixlen:
                change(link, DELETE, network, device=device)
        for _, gateway in ways_out:
            change(link, NEW, ipaddress.IPv4Network(gateway))


def main():
    close()
    rest = ["setpriv", "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all", f"--bounding-set=-all,{KEPT}"]
    os.execvp(rest[0], [*rest, *sys.argv[1:]])


if __name__ == "__main__":
    main()
