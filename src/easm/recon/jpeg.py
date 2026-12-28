"""Read a JPEG at 1/8 size, in grey: enough to tell whether two screenshots look alike.

Python has no image library, and one more dependency would read hostile bytes. A baseline JPEG stores the average of
every 8x8 block as one number (the DC coefficient), so the small picture can be read without
decoding the large one. The bytes are untrusted: everything is bounded, and anything unusual
gives None instead of an error.
"""

import re
import sys
from array import array

MAX_BYTES = 6_000_000
MAX_BLOCKS = 400_000  # a 1440x900 screenshot has about 31,000; this is a few seconds of work
SEGMENT_END = re.compile(rb"\xff+[\x01-\xcf\xd8-\xfe]")
RESTART = re.compile(rb"\xff[\xd0-\xd7]")
END_OF_BLOCK = 128
PADDING = bytes(4096)  # more than the longest possible group of blocks, so reads stay inside the buffer


class _Unsupported(Exception):
    pass


def _need(condition):
    if not condition:
        raise _Unsupported


def _huffman(counts, symbols, entry):
    """Table from the next 16 bits to entry(code length, symbol). 0 means there is no such code."""
    table, position, taken = [0] * 65536, 0, 0
    for length, count in enumerate(counts, 1):
        width = 1 << (16 - length)
        for symbol in symbols[taken : taken + count]:
            _need(position + width <= 65536)
            table[position : position + width] = [entry(length, symbol)] * width
            position += width
        taken += count
    return table


def _dc_entry(length, size):
    return length | size << 8 if size <= 11 else 0


def _ac_entry(length, symbol):
    """Bits to skip, and how many coefficients that covers. The values themselves are not needed."""
    run, size = symbol >> 4, symbol & 15
    if size:
        return length + size | (run + 1) << 8
    return length | {0: END_OF_BLOCK, 15: 16}[run] << 8 if run in (0, 15) else 0


def _tables(body, tables):
    while body:
        _need(len(body) >= 17)
        kind, slot, counts = body[0] >> 4, body[0] & 15, body[1:17]
        total = sum(counts)
        _need(kind <= 1 and slot <= 3 and total <= 256 and len(body) >= 17 + total)
        tables[kind, slot] = _huffman(counts, body[17 : 17 + total], _ac_entry if kind else _dc_entry)
        body = body[17 + total :]


def _quantizers(body, found):
    while body:
        wide, slot = body[0] >> 4, body[0] & 15
        size = 128 if wide else 64
        _need(wide <= 1 and slot <= 3 and len(body) > size)
        found[slot] = int.from_bytes(body[1 : 2 + wide], "big")  # the first value scales the block average
        body = body[1 + size :]


def _frame(body):
    """(width, height, [(id, across, down, quantizer slot)])"""
    _need(len(body) >= 6 and body[0] == 8 and body[5] in (1, 3) and len(body) == 6 + 3 * body[5])
    height, width = int.from_bytes(body[1:3], "big"), int.from_bytes(body[3:5], "big")
    parts = [(body[i], body[i + 1] >> 4, body[i + 1] & 15, body[i + 2]) for i in range(6, len(body), 3)]
    if len(parts) == 1:
        parts = [(parts[0][0], 1, 1, parts[0][3])]  # with one component, sampling factors mean nothing
    _need(width and height and all(1 <= h <= 4 and 1 <= v <= 4 for _, h, v, _ in parts))
    _need(sum(h * v for _, h, v, _ in parts) <= 10)
    # Brightness comes first and is never stored smaller than colour.
    _need(all(h <= parts[0][1] and v <= parts[0][2] for _, h, v, _ in parts))
    return width, height, parts


def _words(data):
    """The 32 bits that start at every byte. Looking them up is quicker than putting bytes together for every code."""
    found = array("I", bytes(4 * (len(data) - 3)))
    for start in range(4):
        part = array("I", data[start : start + (len(data) - start) // 4 * 4])
        if sys.byteorder == "little":
            part.byteswap()
        found[start::4] = part
    return found


def _decode(data, start, frame, quantizers, tables, restart):
    width, height, parts = frame
    size = int.from_bytes(data[start : start + 2], "big")
    header = data[start + 2 : start + size]
    _need(size >= 8 and len(header) == size - 2 and size == 6 + 2 * header[0])
    if header[0] == 1:  # brightness comes on its own, colour follows later (Chrome does this)
        parts = [(parts[0][0], 1, 1, parts[0][3])]
    _need(header[0] == len(parts))

    _, across, down, slot = parts[0]
    columns, rows = -(-width // (8 * across)), -(-height // (8 * down))  # groups of blocks
    groups = columns * rows
    _need(groups * sum(h * v for _, h, v, _ in parts) <= MAX_BLOCKS)
    _need(slot in quantizers)
    plan = []  # one entry per block of a group: (component number, DC table, AC table)
    for number, (name, h, v, _) in enumerate(parts):
        _need(header[1 + 2 * number] == name)
        picked = header[2 + 2 * number]
        _need((0, picked >> 4) in tables and (1, picked & 15) in tables)
        plan += [(number, tables[0, picked >> 4], tables[1, picked & 15])] * (h * v)

    start += size
    end = SEGMENT_END.search(data, start)
    _need(end)
    pieces = [piece.replace(b"\xff\x00", b"\xff") for piece in RESTART.split(data[start : end.start()])]
    each = restart or groups
    _need(len(pieces) == -(-groups // each))

    # One table for all pieces, because there can be as many as groups. Who reads past the end of a piece only gets
    # further away from it, and `limit` refuses that after the group.
    words, limit = _words(b"".join(pieces) + PADDING), 0
    averages = []  # brightness blocks in the order they are stored
    for index, piece in enumerate(pieces):
        at = limit
        limit += 8 * len(piece)
        last = [0] * len(parts)
        for _ in range(min(each, groups - index * each)):
            for number, dc, ac in plan:
                code = dc[words[at >> 3] >> (16 - (at & 7)) & 0xFFFF]
                if not code:
                    raise _Unsupported
                at += code & 255
                if size := code >> 8:
                    value = words[at >> 3] >> (32 - (at & 7) - size) & (1 << size) - 1
                    last[number] += value if value >> (size - 1) else value - (1 << size) + 1
                    at += size
                if not number:
                    averages.append(last[0])
                k = 1
                while k < 64:
                    code = ac[words[at >> 3] >> (16 - (at & 7)) & 0xFFFF]
                    if not code:
                        raise _Unsupported
                    at += code & 255
                    k += code >> 8
                if not (k == 64 or k > END_OF_BLOCK):
                    raise _Unsupported
            _need(at <= limit)
    return _picture(averages, quantizers[slot], columns, across, down, -(-width // 8), -(-height // 8))


def _picture(averages, scale, columns, across, down, wide, high):
    """Put the blocks in reading order and turn them into brightness 0-255."""
    shades = {value: min(255, max(0, (value * scale >> 3) + 128)) for value in set(averages)}
    grey = [shades[value] for value in averages]
    rows, group = [], across * down
    for y in range(high):
        first = (y // down) * columns * group + (y % down) * across
        line = [0] * (columns * across)
        for x in range(across):
            line[x::across] = grey[first + x : first + x + columns * group : group][:columns]
        rows.append(bytes(line[:wide]))
    return wide, high, b"".join(rows)


def _read(data):
    _need(data[:2] == b"\xff\xd8" and len(data) <= MAX_BYTES)
    at, frame, quantizers, tables, restart = 2, None, {}, {}, 0
    while True:
        _need(at + 4 <= len(data) and data[at] == 0xFF)
        marker = data[at + 1]
        if marker == 0xFF:  # fill byte
            at += 1
            continue
        if marker == 0xDA:
            _need(frame)
            return _decode(data, at + 2, frame, quantizers, tables, restart)
        size = int.from_bytes(data[at + 2 : at + 4], "big")
        body = data[at + 4 : at + 2 + size]
        _need(size >= 2 and len(body) == size - 2)
        if marker in (0xC0, 0xC1):
            _need(not frame)
            frame = _frame(body)
        elif marker == 0xC4:
            _tables(body, tables)
        elif marker == 0xDB:
            _quantizers(body, quantizers)
        elif marker == 0xDD:
            _need(size == 4)
            restart = int.from_bytes(body, "big")
        else:
            _need(marker == 0xFE or 0xE0 <= marker <= 0xEF)  # comments and metadata; no progressive files
        at += 2 + size


def thumbnail(data):
    """(width, height, brightness bytes row by row) at 1/8 size, or None if the file cannot be read."""
    try:
        return _read(bytes(data))
    except (_Unsupported, IndexError, ValueError, OverflowError):
        return None
