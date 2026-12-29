"""Leaves the places of possible faults out of the memory of a server. learn.py does this before the last link.

For each spot in the source where a fault may happen the compiler keeps the name of the file, the line and the column. The name stands there
as an address, and a program that lies somewhere else at each start has to write all of its addresses then. What it writes to is memory of
its own, so thousands of places cost about 100 KB that no visitor ever needs.

Here the address becomes the distance from the place to the name, which is the same wherever the program lies. The highest bit of the length
says so, and crates/jetgate/src/faults.rs, the only one who reads such a place, reckons with it. A place is only changed if every use of it
is the last thing before a call of a function that reports a fault, in the register in which that function expects it.
"""

import re
import struct
import sys
from pathlib import Path

# The functions that report a fault, and where they expect the place.
REPORTS = [
    (
        re.compile(r"9panicking(5panic|9panic_fmt|18panic_bounds_check)$|6option13expect_failed$|copy_from_slice_impl17len_mismatch_fail$"),
        "dx",
    ),
    (re.compile(r"9panicking11panic_const\d+panic_const_\w+$|6option13unwrap_failed$|4cell\d+panic_already_(mutably_)?borrowed$"), "di"),
    (re.compile(r"6thread5local18panic_access_error$"), "di"),
    (re.compile(r"5slice5index16slice_index_fail$"), "cx"),
    (re.compile(r"6result13unwrap_failed$|3str16slice_error_fail$"), "r8"),
]
REGISTERS = "ax cx dx bx sp bp si di r8 r9 r10 r11 r12 r13 r14 r15".split()
#: The section for them. The linker gives it a place among what nobody writes to.
SECTION = b"rodata_places\0"
#: The kinds of a reference: an address, a distance of 32 bits, that of a call, and a distance of 64 bits.
ADDRESS, NEAR, CALL, FAR = 1, 2, 4, 24
RELATIVE, LONGEST, STRAIGHT = 1 << 63, 400, 48


class Object:
    """An object file, as far as it is needed here."""

    def __init__(self, data):
        self.data = data
        table = struct.unpack_from("<Q", data, 0x28)[0]
        size, number, names = struct.unpack_from("<HHH", data, 0x3A)
        self.head = lambda index: table + index * size
        first = struct.unpack_from("<IIQQQQIIQQ", data, table)
        number, names = number or first[5], first[6] if names == 0xFFFF else names
        self.sections = [struct.unpack_from("<IIQQQQIIQQ", data, self.head(index)) for index in range(number)]
        self.texts = self.sections[names][4]
        symbols = next(one for one in self.sections if one[1] == 2)
        self.symbols, self.words = symbols[4], self.sections[symbols[6]][4]
        self.more = next((one[4] for one in self.sections if one[1] == 18), None)
        self.references = {one[7]: index for index, one in enumerate(self.sections) if one[1] == 4}

    def text(self, start):
        return self.data[start : self.data.index(0, start)].decode()

    def name(self, index):
        return self.text(self.texts + self.sections[index][0])

    def symbol(self, info):
        """The section and the place in it that a reference leads to, and its name if it has one."""
        at = self.symbols + 24 * (info >> 32)
        name, _, _, section, value, _ = struct.unpack_from("<IBBHQQ", self.data, at)
        if section == 0xFFFF:
            section = struct.unpack_from("<I", self.data, self.more + 4 * (info >> 32))[0]
        return section, value, name

    def refers(self, index):
        start, length = self.sections[self.references[index]][4:6]
        return list(struct.iter_unpack("<QQq", self.data[start : start + length]))


def places(one):
    """The sections that hold one place each: the address of a name that ends in .rs, its length, the line and the column."""
    found = set()
    for index, reference in one.references.items():
        section = one.sections[index]
        if section[5] != 24 or section[2] & 7 != 3 or one.sections[reference][5] != 24:
            continue
        ((at, info, more),) = one.refers(index)
        length = struct.unpack_from("<Q", one.data, section[4] + 8)[0]
        if at == 0 and info & 0xFFFFFFFF == ADDRESS and length < LONGEST:
            where, value, _ = one.symbol(info)
            start = one.sections[where][4] + value + more
            if one.data[start : start + length].endswith(b".rs"):
                found.add(index)
    return found


def is_report(one, code, references, number):
    """Whether this use of a place in a function is nothing but the way into a report of a fault."""
    at = references[number][0]
    first, second, third = one.data[code + at - 3 : code + at]
    if first & 0xFB != 0x48 or second != 0x8D or third & 0xC7 != 5:
        return False
    register = REGISTERS[(third >> 3 & 7) + (8 if first & 4 else 0)]
    for to, info, _ in references[number + 1 : number + 4]:
        if to - at > STRAIGHT:
            return False
        if info & 0xFFFFFFFF in (NEAR, CALL) and one.data[code + to - 1] in (0xE8, 0xE9):
            section, _, name = one.symbol(info)
            called = one.text(one.words + name) if name else one.name(section)
            return any(names.search(called) and register == wanted for names, wanted in REPORTS)
    return False


def change(path):
    """Changes the places in this object. Returns how many, and how many there are."""
    one = Object(Path(path).read_bytes())
    found, others = places(one), set()
    for index in one.references:
        is_code = one.sections[index][2] & 4
        references = sorted(one.refers(index)) if is_code else one.refers(index)
        for number, (_, info, _) in enumerate(references):
            section = one.symbol(info)[0]
            if section in found and not (is_code and is_report(one, one.sections[index][4], references, number)):
                others.add(section)
    new, changed = bytearray(one.data), 0
    for index in found - others:
        name, start = one.texts + one.sections[index][0], one.sections[index][4]
        if len(one.text(name)) < len(SECTION):
            continue
        reference = one.sections[one.references[index]][4]
        info, length = struct.unpack_from("<Q", new, reference + 8)[0], struct.unpack_from("<Q", new, start + 8)[0]
        new[name : name + len(SECTION)] = SECTION
        struct.pack_into("<Q", new, one.head(index) + 8, one.sections[index][2] & ~1)
        struct.pack_into("<Q", new, reference + 8, info & ~0xFFFFFFFF | FAR)
        struct.pack_into("<Q", new, start + 8, length | RELATIVE)
        changed += 1
    Path(path).write_bytes(new)
    return changed, len(found)


def check(path):
    """Reads the places in the finished program in the way faults.rs does. Returns how many there are. Each must lead to a name."""
    data = Path(path).read_bytes()
    table, (size, number, names) = struct.unpack_from("<Q", data, 0x28)[0], struct.unpack_from("<HHH", data, 0x3A)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + index * size) for index in range(number)]
    count = 0
    for name, _, _, address, offset, length, *_ in sections:
        if not data.startswith(SECTION, sections[names][4] + name):
            continue
        for at in range(0, length, 24):
            distance, long = struct.unpack_from("<qQ", data, offset + at)
            to = address + at + distance
            start = next((to - one[3] + one[4] for one in sections if one[3] <= to < one[3] + one[5]), 0)
            if not long & RELATIVE or not data[start : start + (long ^ RELATIVE)].endswith(b".rs"):
                sys.exit(f"The place at {address + at:#x} in {path} leads nowhere.")
            count += 1
    return count


if __name__ == "__main__":
    for one in sys.argv[1:]:
        print(one, *change(one))
