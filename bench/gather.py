"""Puts what each kind of visitor needs of the program side by side. learn.py does this at the end of a build.

The system reads a program in pieces of 64 KB, and counts such a piece even if only one function in it was needed. So the functions and
constants that are really used have to lie together, and nobody can tell which ones these are from counts alone: the libraries in C have
none, and constants neither.

So the program is linked once more with each function and each constant in a page of memory of its own. Each kind of visit is then made
to a server that has just started, and the system says which pages were used. With that list the program is linked a last time.
"""

import bisect
import collections
import ctypes
import http.client
import multiprocessing
import os
import re
import shutil
import signal
import ssl
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

PAGE = 4096
APPLICATION, FIRST = 8090, 8100
OLD = {"JETGATE_WITHOUT_IO_URING": "1"}
WAYS = [("rules off", {}), ("rules off", OLD), ("rules update off", {}), ("rules update off", OLD)]
# A browser asks for more than others do, such as a smaller certificate and keys that a quantum computer cannot find.
KINDS = ["rest", "forward", "files", "secure", "browser", "http2", "http3"]
# The server tidies up every five seconds, and that has to be seen too.
SECONDS, CONNECTIONS = 7, 64
SITE = """
workers 2
log off
{rules}
* {{
  listen 127.0.0.1:{plain}
  listen 127.0.0.1:{secure} tls
  certificate {folder}/site.pem {folder}/site.key
  /files/* {{
    files {folder}/www
  }}
  /* {{
    app 127.0.0.1:{application}
  }}
}}
"""
ANSWERS = """
workers 2
log off
rules off
* {{
  listen 127.0.0.1:{application}
  files {folder}/www
}}
"""
# The numbers of the system on x86_64.
TRACE_ME, READ, WRITE, STEP, LET_GO, GET_NUMBERS, SET_NUMBERS = 0, 1, 4, 9, 17, 12, 13
ADVISE, NOT_IN_A_DUMP, SYSTEM_CALL = 28, 16, 0x050F
AX, DI, SI, DX, WAS_AX, NEXT = 10, 14, 13, 12, 15, 16


def keep(folder, given):
    """Stands in for the linker, and keeps what it was given for the program."""
    if any(re.search(r"/jetgate-[0-9a-f]+$", one) for one in given):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        kept = []
        for number, one in enumerate(given):
            if one.endswith((".o", ".a", ".rlib")) and os.path.isfile(one):
                one = shutil.copy2(one, folder / f"{number}-{Path(one).name}")
            kept.append(str(one))
        (folder / "given").write_text("\n".join(kept))
    sys.exit(subprocess.run(["cc", *given]).returncode)


def link(given, program, *more):
    """Links the program again. Says why if that does not work."""
    given = [one for one in given if "symbol-ordering-file" not in one]
    given[given.index("-o") + 1] = str(program)
    return subprocess.run(["cc", *map(str, more), *given], capture_output=True, text=True)


def spread(data, start):
    """Gives each function and each constant of this object a page of its own. Only the wish in its table changes, nothing moves."""
    if data[start : start + 4] != b"\x7fELF":
        return
    table = struct.unpack_from("<Q", data, start + 0x28)[0]
    size, number, names = struct.unpack_from("<HHH", data, start + 0x3A)

    def section(index):
        return struct.unpack_from("<IIQQQQIIQQ", data, start + table + index * size)

    if not table:
        return
    # An object with very many of them says so in the first one.
    number, names = number or section(0)[5], section(0)[6] if names == 0xFFFF else names
    texts = start + section(names)[4]
    for index in range(number):
        name, kind, flags, _, _, length, *_ = section(index)
        name = data[texts + name : data.index(0, texts + name)]
        # It has to be in memory and not writable: a function, or a constant that needs no correction at the start. Texts and numbers
        # that the linker merges stay together, because each of them would get a page.
        if length and flags & 0x17 in (2, 6) and (flags & 4 or kind == 1 and name.startswith(b".rodata")):
            struct.pack_into("<Q", data, start + table + index * size + 48, PAGE)


def link_apart(kept, folder):
    """The program with everything in pages of its own, and the map that the linker draws of it."""
    given = (kept / "given").read_text().split("\n")
    sources = {index: one for index, one in enumerate(given) if one.startswith(f"{kept}/")}
    # A program that brings its C library has it from the system, and there it lies in archives too.
    own = ["libc.a", "libm.a", "libgcc.a", "libgcc_eh.a"] if {"-static-pie", "-static"} & set(given) else []
    found = [subprocess.run(["cc", f"-print-file-name={one}"], capture_output=True, text=True).stdout.strip() for one in own]
    (folder / "libraries").mkdir(parents=True)
    for index, one in [*sources.items(), *((None, one) for one in found if os.path.isabs(one))]:
        data = bytearray(Path(one).read_bytes())
        at = 8 if data[:8] == b"!<arch>\n" else 0
        if not at and index is None:
            # Only a line that names other libraries.
            continue
        spread(data, 0)
        while at and at + 60 <= len(data):
            length = int(data[at + 48 : at + 58])
            spread(data, at + 60)
            at += 60 + length + length % 2
        new = folder / ("libraries" if index is None else "") / Path(one).name
        new.write_bytes(data)
        if index is not None:
            given[index] = str(new)
    return link(given, folder / "jetgate", f"-L{folder}/libraries", f"-Wl,-Map={folder}/map")


def start(command, folder, text, more, apart):
    """Starts a server. With `apart` each page of the program is a mapping of its own, so nothing comes along with its neighbours."""
    folder.mkdir()
    (folder / "jetgate.conf").write_text(text)
    system = ctypes.CDLL(None, use_errno=True)
    system.ptrace.restype = ctypes.c_long
    system.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]

    def wait_for_us():
        system.ptrace(TRACE_ME, 0, None, None)

    said = (folder / "said.txt").open("w")
    environment = {**os.environ, "JETGATE_STATE": str(folder / "state"), **more}
    running = subprocess.Popen([command, folder], stdout=said, stderr=said, env=environment, preexec_fn=wait_for_us if apart else None)
    if not apart:
        return running
    pid = running.pid
    os.waitpid(pid, 0)
    before, now = (ctypes.c_ulong * 27)(), (ctypes.c_ulong * 27)()
    system.ptrace(GET_NUMBERS, pid, None, ctypes.byref(before))
    code = system.ptrace(READ, pid, before[NEXT], None)
    system.ptrace(WRITE, pid, before[NEXT], code & ~0xFFFF | SYSTEM_CALL)
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        if not line.endswith(str(command)):
            continue
        low, high = (int(one, 16) for one in line.split()[0].split("-"))
        # A wish that changes nothing, for every second page: the system has to note it, so the pages part.
        for place in range(low + PAGE, high, 2 * PAGE):
            ctypes.memmove(now, before, ctypes.sizeof(now))
            now[AX], now[WAS_AX], now[DI], now[SI], now[DX] = ADVISE, 2**64 - 1, place, PAGE, NOT_IN_A_DUMP
            system.ptrace(SET_NUMBERS, pid, None, ctypes.byref(now))
            system.ptrace(STEP, pid, None, None)
            os.waitpid(pid, 0)
    system.ptrace(WRITE, pid, before[NEXT], code)
    system.ptrace(SET_NUMBERS, pid, None, ctypes.byref(before))
    system.ptrace(LET_GO, pid, None, None)
    return running


def wait(running, port, folder):
    """Until the server listens there."""
    while f":{port:04X} 00000000:0000 0A" not in Path("/proc/net/tcp").read_text():
        if running.poll() is not None:
            raise RuntimeError("The server has not started. It said:\n" + (folder / "said.txt").read_text())
        time.sleep(0.1)


def rest(pid):
    """Until the server has done nothing for a second. On a busy machine it takes longer to start, and all of that would count as used."""
    until, before = time.monotonic() + 60, None
    while (now := Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[11:13]) != before:
        if time.monotonic() > until:
            raise RuntimeError("The server does not come to rest after its start.")
        before = now
        time.sleep(1)


def forget(pid):
    """Has the system forget which pages were used. The processor remembers where the busiest ones lie, and as long as it does, the system
    does not hear of them again. So the most important functions would be missing. Only the second line empties that memory too."""
    for what in ("1", "4"):
        Path(f"/proc/{pid}/clear_refs").write_text(what)


def hold_up(running, done):
    """Stops the server for a moment again and again, so that many visitors wait for it at once, as they do on a busy day."""
    while not done.wait(0.1):
        running.send_signal(signal.SIGSTOP)
        done.wait(0.04)
        running.send_signal(signal.SIGCONT)


class Returning(http.client.HTTPSConnection):
    """A visitor who shows, with each new connection, the ticket that the server gave with the last one."""

    ticket = None

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname="localhost", session=self.ticket)

    def close(self):
        if self.sock:
            self.ticket = self.sock.session
        super().close()


def ask(line, pages, fields, until, answers):
    """Asks for these pages, one after the other."""
    while time.monotonic() < until:
        for page in pages:
            line.request("GET", page, headers=fields)
            answers.append(len(line.getresponse().read()))
    # Some leave before the answer has come.
    line.close()
    line.request("GET", pages[0], headers=fields)
    line.close()


def look(job):
    """Makes one kind of visit to a server that has just started. Returns the places in its program that were used."""
    number, kind, (rules, more), folder, compare = job
    plain, secure = FIRST + 2 * number, FIRST + 2 * number + 1
    site = SITE.format(rules=rules, plain=plain, secure=secure, folder=folder, application=APPLICATION)
    own = folder / f"look-{number}"
    running = start(folder / "apart/jetgate", own, site, more, True)
    done = threading.Event()
    try:
        wait(running, secure, own)
        # What only the start needs goes away once nobody visits.
        rest(running.pid)
        forget(running.pid)
        crowd = threading.Thread(target=hold_up, args=(running, done))
        if kind != "rest":
            crowd.start()
        if kind in ("forward", "files", "secure"):
            anybody = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            anybody.check_hostname, anybody.verify_mode = False, ssl.CERT_NONE
            front, until, answers, visitors = "/files" if kind == "files" else "", time.monotonic() + SECONDS, [], []
            for number in range(CONNECTIONS):
                line = http.client.HTTPConnection("127.0.0.1", plain, timeout=20)
                if kind == "secure":
                    line = (Returning if number % 8 < 4 else http.client.HTTPSConnection)("127.0.0.1", secure, timeout=20, context=anybody)
                pages = [f"{front}/small", f"{front}/large"][: 1 + (number % 8 == 0)]
                # Some of them come with a new connection each time.
                fields = {"Connection": "close"} if kind == "secure" and number % 4 == 1 else {}
                visitors.append(threading.Thread(target=ask, args=(line, pages, fields, until, answers)))
            [one.start() for one in visitors]
            [one.join() for one in visitors]
            if set(answers) != {1024, 65536}:
                raise RuntimeError("The server has not answered as it should.")
        elif kind == "rest":
            ask(http.client.HTTPConnection("127.0.0.1", plain, timeout=20), ["/small"], {}, time.monotonic() + 0.1, [])
            # By then it has also closed the connection to the application.
            time.sleep(SECONDS + 3)
        else:
            here, protocol = f"127.0.0.1:{secure}", {"browser": "1", "http2": "2", "http3": "3"}[kind]
            for exchange in ("new", "usual"):
                command = [compare, here, here, folder / "gather.txt", "--roots", folder / "own.pem", "--protocols", protocol]
                subprocess.run([*command, "--at-once", "16", "--rounds", "20", "--exchange", exchange], check=True, capture_output=True)
        done.set()
        if kind != "rest":
            crowd.join()
            # The server still sees them off.
            time.sleep(0.2)
        places, place = set(), None
        for line in Path(f"/proc/{running.pid}/smaps").read_text().splitlines():
            if re.match(r"[0-9a-f]+-[0-9a-f]+ ", line):
                low, high, rights, offset = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+)", line).groups()
                ours = line.endswith(str(folder / "apart/jetgate")) and rights[1] == "-"
                place = range(int(offset, 16), int(offset, 16) + int(high, 16) - int(low, 16), PAGE) if ours else None
            elif place and line.startswith("Referenced:") and line.split()[1] != "0":
                places.update(place)
        return places
    finally:
        done.set()
        running.send_signal(signal.SIGCONT)
        running.send_signal(signal.SIGTERM)
        running.wait(60)


def contents(folder, tool):
    """Where each function and each constant lies: the address, the size, and its name."""
    said = subprocess.run([tool, "-nS", folder / "jetgate"], capture_output=True, text=True, check=True).stdout
    lines = [line.split(None, 3) for line in said.splitlines()]
    functions = sorted((int(line[0], 16), int(line[1], 16), line[3]) for line in lines if len(line) == 4 and line[2] in "tTwWiI")
    constants = []
    for line in (folder / "map").open():
        found = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+\d+\s{9}(\S.*):\((\.rodata[^)]*)\)$", line)
        if found and int(found[2], 16):
            constants.append((int(found[1], 16), int(found[2], 16), (Path(found[3]).name, found[4])))
    return functions, sorted(constants)


def rank(needed):
    """Who needs a thing decides where it lies: what everybody needs lies between what only some of them need."""
    plain = {kind for kind, guarded in needed if not guarded}
    if not plain:
        return 0
    if "files" in plain:
        return 2 if plain & {"forward", "rest"} else 1
    if "http2" in plain and not plain & {"forward", "secure", "browser"}:
        return 5
    return next((place for place, kind in ((3, "forward"), (3, "rest"), (4, "secure"), (6, "browser"), (6, "http2")) if kind in plain), 7)


def visit(folder, kept, compare, tool, before):
    """Finds out what is used, and writes the order of the functions and the place of the constants."""
    apart = folder / "apart"
    done = link_apart(kept, apart)
    if done.returncode:
        sys.exit(f"The program cannot be linked with everything in pages of its own:\n{done.stderr[-2000:]}")
    (folder / "www/small").write_bytes(b"x" * 1024)
    (folder / "www/large").write_bytes(b"x" * 65536)
    pages = ["small", "files/small", "large", "files/large"]
    (folder / "gather.txt").write_text("".join(f"https://files.test/{page}\n" for page in pages))
    answers = ANSWERS.format(folder=folder, application=APPLICATION)
    application = start(apart / "jetgate", folder / "answers", answers, {}, False)
    jobs = [(number, kind, way, folder, compare) for number, (kind, way) in enumerate((kind, way) for way in WAYS for kind in KINDS)]
    try:
        wait(application, APPLICATION, folder / "answers")
        with ProcessPoolExecutor(max(1, min(12, os.cpu_count() // 4)), multiprocessing.get_context("fork")) as pool:
            seen = list(pool.map(look, jobs))
    finally:
        application.send_signal(signal.SIGTERM)
        application.wait(60)
    data = (apart / "jetgate").read_bytes()
    first, size, number = struct.unpack_from("<Q", data, 0x20)[0], *struct.unpack_from("<HH", data, 0x36)
    parts = [struct.unpack_from("<IIQQQQQQ", data, first + index * size) for index in range(number)]
    parts = [(part[2], part[3], part[5]) for part in parts if part[0] == 1]
    found = []
    for things in contents(apart, tool):
        starts, needed, sizes = [one[0] for one in things], collections.defaultdict(set), {}
        for (_, kind, (rules, _), *_), places in zip(jobs, seen, strict=True):
            for place in places:
                # The first and the last page of a part may hold the end of another one.
                address = next(place - offset + at for offset, at, length in parts if offset // PAGE * PAGE <= place < offset + length)
                index = bisect.bisect(starts, address + PAGE - 1) - 1
                while index >= 0 and things[index][0] + things[index][1] > address:
                    needed[things[index][2]].add((kind, rules != "rules off"))
                    sizes[things[index][2]] = things[index][1]
                    index -= 1
        found.append((needed, sizes))
    (functions, sizes), (constants, more) = found
    known = {name: place for place, name in enumerate(before)}
    front = sorted(functions, key=lambda name: (rank(functions[name]), known.get(name, len(known)), sizes[name]))
    (folder / "order.txt").write_text("\n".join([*front, *(name for name in before if name not in functions)]) + "\n")
    lines = []
    for file, section in sorted(constants, key=lambda one: (rank(constants[one]), more[one])):
        archive = re.fullmatch(r"(.*)\((.*)\)", file)
        file = "*" if file == "<internal>" else f"*{archive[1]}:{archive[2]}" if archive else f"*{file}"
        lines.append(f"    {file}({section})")
    inside = "\n".join(dict.fromkeys(lines))
    text = f"SECTIONS\n{{\n  .rodata.first : ALIGN(65536)\n  {{\n{inside}\n  }}\n}}\nINSERT BEFORE .rodata;\n"
    (folder / "constants.ld").write_text(text if lines else "")
    print(f"Used: {sum(sizes.values()) >> 10} KB of functions, {sum(more.values()) >> 10} KB of constants.")
