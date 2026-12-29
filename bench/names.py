"""Makes what learn.py has learned on one kind of processor fit the program for another one.

usage: names.py LEARNED TARGET FOLDER

LEARNED is the folder that learn.py left. FOLDER gets its counts.profdata and order.txt with the names that functions have in a program for
TARGET, for example aarch64-unknown-linux-gnu.

same-names.sh gives our own crates the same number everywhere. But the standard library comes ready-made, with other numbers for each kind of
system, and most names mention it: a list of headers is a Vec, and Vec is a part of it. So these numbers are exchanged. A name also points
back to places in itself, and those move when a number is longer or shorter. That is why each name is read as rustc writes it:
https://doc.rust-lang.org/rustc/symbol-mangling/v0.html
"""

import re
import subprocess
import sys
from pathlib import Path

DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


class Name:
    """Reads a name from left to right, and writes the new one on the way."""

    def __init__(self, text, numbers):
        self.text, self.numbers, self.at, self.new, self.places = text, numbers, 0, "", {}

    def next(self, kinds):
        return self.text[self.at] in kinds

    def take(self, count=1):
        part = self.text[self.at : self.at + count]
        self.at += count
        self.new += part
        return part

    def number(self):
        self.take(self.text.index("_", self.at) + 1 - self.at)

    def maybe(self, kind):
        if self.next(kind):
            self.take()
            self.number()

    def until_end(self, read):
        while not self.next("E"):
            read()
        self.take()

    def back(self):
        self.take()
        end = self.text.index("_", self.at)
        place = 0
        for digit in self.text[self.at : end]:
            place = place * 62 + DIGITS.index(digit)
        place = self.places[place + 1 if end > self.at else 0]
        self.at, digits = end + 1, ""
        if place:
            place -= 1
            digits = DIGITS[place % 62]
            while place := place // 62:
                digits = DIGITS[place % 62] + digits
        self.new += f"{digits}_"

    def word(self):
        length = re.compile(r"u?(0|[1-9][0-9]*)_?").match(self.text, self.at)
        self.take(length.end() - self.at)
        return self.take(int(length[1]))

    def crate(self):
        found = re.compile(r"s([0-9A-Za-z]*)_").match(self.text, self.at)
        if found:
            self.at = found.end()
            self.new += f"s{self.numbers.get(found[1], found[1])}_"
        self.word()

    def path(self):
        self.places[self.at] = len(self.new)
        if self.next("B"):
            return self.back()
        kind = self.take()
        if kind == "C":
            self.crate()
        elif kind in "MX":
            self.maybe("s")
            self.path()
            self.type()
            if kind == "X":
                self.path()
        elif kind == "Y":
            self.type()
            self.path()
        elif kind == "N":
            self.take()
            self.path()
            self.maybe("s")
            self.word()
        elif kind == "I":
            self.path()
            self.until_end(self.argument)
        else:
            raise ValueError(kind)

    def argument(self):
        if self.next("K"):
            self.take()
            self.constant()
        elif self.next("L"):
            self.maybe("L")
        else:
            self.type()

    def type(self):
        if self.next("BCIMNXY"):
            return self.path()
        self.places[self.at] = len(self.new)
        kind = self.take()
        if kind in "ASPORQ":
            if kind in "RQ":
                self.maybe("L")
            self.type()
            if kind == "A":
                self.constant()
        elif kind == "T":
            self.until_end(self.type)
        elif kind == "F":
            self.maybe("G")
            if self.next("U"):
                self.take()
            if self.next("K"):
                self.take()
                self.take() if self.next("C") else self.word()
            self.until_end(self.type)
            self.type()
        elif kind == "D":
            self.maybe("G")
            self.until_end(self.trait)
            self.maybe("L")
        elif not kind.islower():
            raise ValueError(kind)

    def trait(self):
        self.path()
        while self.next("p"):
            self.take()
            self.word()
            self.type()

    def constant(self):
        if self.next("B"):
            return self.back()
        self.places[self.at] = len(self.new)
        kind = self.take()
        if kind in "RQ":
            self.constant()
        elif kind in "AT":
            self.until_end(self.constant)
        elif kind == "V":
            self.path()
            kind = self.take()
            if kind == "T":
                self.until_end(self.constant)
            elif kind == "S":
                self.until_end(self.field)
        elif kind != "p":
            self.number()

    def field(self):
        self.maybe("s")
        self.word()
        self.constant()


def translate(name, numbers):
    """The name in the other program. One that nobody can read stays as it is."""
    one = Name(name[2:], numbers)
    try:
        one.path()
        if one.at < len(one.text) and one.next("BCIMNXY"):
            one.path()
    except (AttributeError, IndexError, KeyError, ValueError):
        return name
    return "_R" + one.new + one.text[one.at :]


def standard(home, tool):
    """For each kind of system that is installed: the crates of the standard library and their numbers."""
    found = {}
    for folder in home.glob("lib/rustlib/*-linux-*/lib"):
        said = subprocess.run([tool, *folder.glob("*.rlib")], capture_output=True, text=True).stdout
        found[folder.parent.name] = {
            (name[: int(size)], number) for number, size, name in re.findall(r"Cs([0-9A-Za-z]+)_(\d+)([a-z]\w*)", said)
        }
    return found


def main():
    learned, target, folder = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    home = Path(subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip())
    tool = next(home.glob("lib/rustlib/*/bin/llvm-profdata"), None)
    if not tool:
        sys.exit("The compiler's tool for such counts is missing. Get it with: rustup component add llvm-tools")
    found = standard(home, tool.with_name("llvm-nm"))
    if target not in found:
        sys.exit(f"The standard library for {target} is missing. Get it with: rustup target add {target}")
    here = dict(found[target])
    numbers = {number: here[name] for crates in found.values() for name, number in crates if name in here}
    order = (learned / "order.txt").read_text()
    if not any(f"Cs{number}_" in order for number in numbers):
        sys.exit("What was learned comes from another version of Rust, so its names do not fit.")
    folder.mkdir(parents=True, exist_ok=True)

    def fitting(text):
        return re.sub(r"_R[A-Z]\w+", lambda name: translate(name[0], numbers), text)

    # Through files, because from a pipe the tool takes nothing, without a word.
    text, counts = folder / "counts.txt", folder / "counts.profdata"
    subprocess.run([tool, "merge", "--text", learned / "counts.profdata", "-o", text], check=True)
    text.write_text(fitting(text.read_text()))
    subprocess.run([tool, "merge", text, "-o", counts], check=True)
    text.unlink()
    shown = [
        subprocess.run([tool, "show", one], capture_output=True, text=True, check=True).stdout for one in (learned / counts.name, counts)
    ]
    before, after = (int(re.search(r"Total functions: (\d+)", one)[1]) for one in shown)
    if before != after:
        sys.exit(f"There were counts for {before} functions, and now there are {after}.")
    # The last one: whoever finds it knows that everything is there.
    (folder / "order.txt").write_text(fitting(order))


if __name__ == "__main__":
    main()
