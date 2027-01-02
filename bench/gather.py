"""Puts what each kind of visitor needs of the program side by side. learn.py does this at the end of a build.

The system reads a program in pieces of 64 KB, and counts such a piece even if only one function in it was needed. So the functions and
constants that are really used have to lie together, and nobody can tell which ones these are from counts alone: the libraries in C have
none, and constants neither.

So the program is linked once more with each function and each constant in a page of memory of its own. Each kind of visit is then made
to a server that has just started, and the system says which pages were used. With that list the program is linked a last time.
"""

import bisect
import collections
import contextlib
import ctypes
import http.client
import multiprocessing
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

PAGE = 4096
APPLICATION, FIRST = 8090, 8100
OLD = {"JETGATE_WITHOUT_IO_URING": "1"}
WAYS = [("rules off", {}), ("rules off", OLD), ("rules update off", {}), ("rules update off", OLD)]
# A browser asks for more than others do, such as a smaller certificate and keys that a quantum computer cannot find.
KINDS = ["start", "first", "rest", "forward", "files", "secure", "browser", "http2", "http3"]
# The server tidies up every five seconds, and that has to be seen too.
SECONDS, CONNECTIONS = 7, 64
SITE = """
workers 2
log off
{rules}
* {{
  listen 127.0.0.1:{plain}
{certificate}
  /files/* {{
    files {folder}/www
  }}
  /* {{
    app 127.0.0.1:{application}
  }}
}}
"""
# A site without it does not look after certificates either, and that is much of the program.
CERTIFICATE = """
  listen 127.0.0.1:{secure} tls
  certificate {folder}/site.pem {folder}/site.key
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
# What the first visitor of a new server is: a check that it answers.
CHECK = {"User-Agent": "curl/8.14.1", "Accept": "*/*"}
# The C library has some functions once for each kind of processor, and picks one when the program starts.
VERSIONS = re.compile(r"(__[a-z]+)_(?:sse2|avx2?|evex|avx512)(?:_unaligned_erms|_unaligned|_movbe)?")
# Who has to wait for another thread needs these, and no visit can make that happen for certain.
WAITING = re.compile(r"__lll_lock_\w+|.*5futex.*(?:contended|wait|wake)\w*")
# What busy functions rarely need stays close up to this size: parts that the compiler has set aside, and other functions that they call.
SMALL, SMALLER = 1024, 512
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
    if not sources:
        sys.exit(f"The parts of the program are not in {kept}, where the linker was told to find them.")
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


def agree(questions):
    """Answers what the server asks the process before it, until it has ended."""
    with contextlib.suppress(OSError):
        while questions.recv(1 << 16):
            questions.send(b"yes\n")


def start(command, folder, text, more, apart):
    """Starts a server. With `apart` each page of the program is a mapping of its own, so nothing comes along with its neighbours.

    Started by root, jetgate would serve the visitors in a second process. This script is the first one itself, to look at the right one."""
    folder.mkdir()
    (folder / "jetgate.conf").write_text(text)
    system = ctypes.CDLL(None, use_errno=True)
    system.ptrace.restype = ctypes.c_long
    system.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]

    def wait_for_us():
        system.ptrace(TRACE_ME, 0, None, None)

    said = (folder / "said.txt").open("w")
    environment = {**os.environ, "JETGATE_STATE": str(folder / "state"), **more}
    (questions, asks), (news, hears) = (socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET) for _ in range(2))
    lines = asks.fileno(), hears.fileno()
    environment["JETGATE_GUARD"] = f"{lines[0]} {lines[1]} jetgate"
    first = wait_for_us if apart else None
    running = subprocess.Popen([command, folder], stdout=said, stderr=said, env=environment, pass_fds=lines, preexec_fn=first)
    asks.close()
    hears.close()
    running.news = news
    threading.Thread(target=agree, args=(questions,), daemon=True).start()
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


def end(running):
    """Ends the server as a signal to the first process does."""
    running.news.send(f"signal {signal.SIGTERM:d} {os.getpid()} 0 0".encode())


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


def visit_all(visit, calls):
    """Wait for all the visitors and pass a failure in any one of them to the build."""
    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        visitors = [pool.submit(visit, *args) for args in calls]
        for visitor in visitors:
            visitor.result()


def checked_visit(command, rounds, protocols="123"):
    """The comparison can finish successfully and still report missing or different answers."""
    # Like the comparison client, take each page once and open with the first on each host.
    pages = {}
    for line in Path(command[3]).read_text().splitlines():
        url = line.strip().partition("#")[0]
        if not url:
            continue
        page = re.fullmatch(r"https://([^/?]+)(.*)", url)
        if not page:
            raise RuntimeError(f"Check the list of pages in {command[3]}. Each address needs an HTTPS host, for example https://example.org/.")
        host, target = page.groups()
        pages.setdefault(host, {})["/" + target.removeprefix("/")] = None
    expected = collections.Counter()
    for host, targets in pages.items():
        for protocol in protocols:
            expected[host, protocol, "first", next(iter(targets))] += rounds
            for target in targets:
                expected[host, protocol, "next", target] += rounds
    with tempfile.TemporaryDirectory(prefix="visits-") as folder:
        args = [*command, "--rounds", str(rounds), "--protocols", protocols, "--raw", folder]
        done = subprocess.run(args, capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"The training client exited with status {done.returncode}. Check its output and run the build again.\n"
                               f"{done.stdout}{done.stderr}")
        differences = (Path(folder) / "differences.tsv").read_text()
        visits = collections.Counter()
        for line in (Path(folder) / "times.tsv").read_text().splitlines():
            fields = line.split("\t")
            if len(fields) != 8:
                raise RuntimeError("Incomplete record in times.tsv. Check the training client and run the build again.")
            visits[tuple(fields[:4])] += 1
        if differences or not expected or visits != expected:
            matched = sum((visits & expected).values())
            extra = sum(visits.values()) - matched
            raise RuntimeError(f"The training client recorded {matched} of {sum(expected.values())} visits and {extra} extra. "
                               f"Check its answers and run the build again.\n{done.stdout}{differences[:2000]}")
        return done


def ask(line, pages, fields, until, answers):
    """Asks for these pages, one after the other."""
    line.connect()
    if len(pages) > 1:
        # It takes a long answer only bit by bit, and the server has to wait for it.
        line.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    while time.monotonic() < until:
        for page in pages:
            line.request("GET", page, headers=fields)
            answers.append(len(line.getresponse().read()))
    # Some leave before the answer has come, and some of these without a word, while the application still works for them.
    for number in range(8):
        line.close()
        line.request("GET", pages[-1], headers=fields)
        if number % 2:
            line.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            time.sleep(0.0001)
    line.close()


def keep_busy(port):
    """One visitor whose next requests always wait already. So the connection to the application is never free when a worker looks after
    those that are, once a second, and it stops looking."""
    wanted, seen, until = b"GET /small HTTP/1.1\r\nHost: files.test\r\n\r\n" * 50, 0, time.monotonic() + 2.5
    with socket.create_connection(("127.0.0.1", port), timeout=20) as line:
        line.sendall(wanted * 2)
        while time.monotonic() < until:
            seen += line.recv(1 << 16).count(b"HTTP/1.1 200")
            if seen >= 50:
                line.sendall(wanted)
                seen -= 50


def in_memory(pid, program, how):
    """The places in the program that are in memory ("Rss"), or that were used since the last forget() ("Referenced")."""
    places, place = set(), None
    for line in Path(f"/proc/{pid}/smaps").read_text().splitlines():
        if re.match(r"[0-9a-f]+-[0-9a-f]+ ", line):
            low, high, rights, offset = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+)", line).groups()
            ours = line.endswith(f" {program}") and rights[1] == "-"
            place = range(int(offset, 16), int(offset, 16) + int(high, 16) - int(low, 16), PAGE) if ours else None
        elif place and line.startswith(f"{how}:") and line.split()[1] != "0":
            places.update(place)
    return places


def look(job):
    """Makes one kind of visit to a server that has just started. Returns the places in its program that were used."""
    number, kind, (rules, more), folder, compare = job
    plain, secure = FIRST + 2 * number, FIRST + 2 * number + 1
    is_plain = kind in ("start", "first", "rest", "forward", "files")
    certificate = "" if is_plain else CERTIFICATE.format(secure=secure, folder=folder)
    site = SITE.format(rules=rules, plain=plain, certificate=certificate, folder=folder, application=APPLICATION)
    own = folder / f"look-{number}"
    # The system also notes at the file itself that a page was used, no matter by whom. So nobody else may use this one.
    program = folder / f"program-{number}"
    shutil.copy2(folder / "apart/jetgate", program)
    running = start(program, own, site, more, True)
    done = threading.Event()
    try:
        wait(running, plain if is_plain else secure, own)
        rest(running.pid)
        if kind in ("start", "first"):
            # The server gives back what has started it. What is there again now, and after the first visitors, stays for a while.
            places = in_memory(running.pid, program, "Rss")
            if kind == "start":
                return places
            # Several stay at the same time, because the second client of a worker may be given to another one.
            lines = [http.client.HTTPConnection("127.0.0.1", plain, timeout=20) for _ in range(8)]
            for line in lines:
                for page in ("/small?page=1", "/small", "/small"):
                    line.request("GET", page, headers=CHECK)
                    line.getresponse().read()
            line.request("GET", "/small", headers=CHECK)
            # It leaves without a word, and the answer finds nobody.
            line.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            line.close()
            keep_busy(plain)
            time.sleep(0.2)
            return places | in_memory(running.pid, program, "Rss")
        # What only the start needs goes away once nobody visits.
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
                visitors.append((line, pages, fields, until, answers))
            visit_all(ask, visitors)
            if set(answers) != {1024, 65536}:
                raise RuntimeError("The server has not answered as it should.")
        elif kind == "rest":
            ask(http.client.HTTPConnection("127.0.0.1", plain, timeout=20), ["/small"], {}, time.monotonic() + 0.1, [])
            time.sleep(0.5)
            forget(running.pid)
            # By then it has also closed the connection to the application.
            time.sleep(SECONDS + 3)
        else:
            here, protocol = f"127.0.0.1:{secure}", {"browser": "1", "http2": "2", "http3": "3"}[kind]
            for exchange in ("new", "usual"):
                command = [compare, here, here, folder / "gather.txt", "--roots", folder / "own.pem", "--at-once", "16"]
                checked_visit([*command, "--exchange", exchange], 20, protocol)
        done.set()
        if kind != "rest":
            crowd.join()
            # The server still sees them off.
            time.sleep(0.2)
        return in_memory(running.pid, program, "Referenced")
    finally:
        done.set()
        running.send_signal(signal.SIGCONT)
        end(running)
        running.wait(60)
        program.unlink()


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


# The place between what files need and what forwarding needs, for what any server may need, and the one behind both.
BETWEEN, BEHIND = 2.5, 4.5


def rank(needed):
    """Who needs a thing decides where it lies: what everybody needs lies between what only some of them need."""
    if {kind for kind, *_ in needed} == {"rest"}:
        # It depends on the moment who was seen to need this. It has nothing to do with the firewall.
        return BETWEEN
    if all(guarded for _, guarded, _ in needed):
        # Only the firewall.
        return 9
    # What somebody needs without it is no part of it. So those who were seen to need this with it count too.
    kinds, always, common = {kind for kind, *_ in needed}, {"start", "rest"}, {"start", "rest", "first", "forward"}
    # What only io_uring needs lies at the two ends of what files and forwarding need.
    is_new = all(ring for *_, ring in needed)
    if "files" in kinds:
        return 0 if is_new else 2 if kinds & common else 1
    if (kinds & always or kinds == {"first"}) and not is_new:
        # Every server does this, whatever it is for, or only while it has few visitors.
        return BETWEEN
    if "http2" in kinds and not kinds & {*common, "secure", "browser"}:
        return 6
    if kinds & common:
        return 4 if is_new else 3
    return 5 if "secure" in kinds else 7 if kinds & {"browser", "http2"} else 8


def is_rare(name, size, needed):
    """Whether any server may need this function at some time, although the visits have not shown that."""
    if WAITING.fullmatch(name):
        return True
    if any(not guarded for _, guarded, _ in needed.get(name, ())):
        return False
    return name.endswith(".cold") and size <= SMALL and rank(needed.get(name.removesuffix(".cold"), ())) < BETWEEN + 1


def called(data, parts, functions, busy):
    """The small functions that busy ones can call, and those that these can call. When a visitor leaves at a bad moment, some of them are
    needed, and it depends on that moment which ones."""
    starts, places = {}, {}
    for address, size, name in functions:
        if size:
            starts.setdefault(address, (name, size))
            places[name] = (address, size)
    found, new = {}, busy
    for _ in range(2):
        nexts = {}
        for address, size in (places[name] for name in new if name in places):
            code = data[(at := next(address - start + offset for offset, start, length in parts if start <= address < start + length)) : at + size]
            # The signs of a call and of the jumps, each with the distance behind it. A distance that leads to the start of a function by
            # chance does no harm.
            for sign in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", code):
                if sign.end() + 4 <= size:
                    to = address + sign.end() + 4 + struct.unpack_from("<i", code, sign.end())[0]
                    name, length = starts.get(to, ("", 0))
                    if 0 < length <= SMALLER and name not in busy and name not in found:
                        nexts[name] = length
        found.update(nexts)
        new = nexts
    return found


def thrown_away(data, headers, parts, functions, busy):
    """The small functions that throw away what busy ones work on. They stand in the same table, four places before the first of these,
    and the system fills the tables in at the start. Whether a visit sees one depends on when the work ends."""
    names, table = {address: (name, size) for address, size, name in functions if size}, {}
    dynamic = next(header for header in headers if header[0] == 2)
    entries = dict(struct.iter_unpack("<QQ", data[dynamic[2] : dynamic[2] + dynamic[5]]))
    at = next(entries[7] - start + offset for offset, start, length in parts if start <= entries[7] < start + length)
    for place, _, address in struct.iter_unpack("<QQq", data[at : at + entries[8]]):
        table[place] = address
    found = {}
    for place, address in table.items():
        first, _ = names.get(table.get(place + 24), ("", 0))
        name, size = names.get(address, ("", 0))
        if first in busy and "drop_glue" in name and name not in busy and size <= SMALLER:
            found[name] = size
    return found


def visit(folder, kept, compare, tool, before):
    """Finds out what is used, and writes the order of the functions and the place of the constants."""
    apart = folder / "apart"
    done = link_apart(kept, apart)
    if done.returncode:
        sys.exit(f"The program cannot be linked with everything in pages of its own:\n{done.stderr[-2000:]}")
    (folder / "www/small").write_bytes(b"x" * 1024)
    (folder / "www/large").write_bytes(b"x" * 65536)
    for page in ("small", "large"):
        # In this date all numbers are below ten, and only those get a zero in front.
        os.utime(folder / "www" / page, (978_310_861, 978_310_861))
    pages = ["small", "files/small", "large", "files/large"]
    (folder / "gather.txt").write_text("".join(f"https://files.test/{page}\n" for page in pages))
    answers = ANSWERS.format(folder=folder, application=APPLICATION)
    application = start(apart / "jetgate", folder / "answers", answers, {}, False)
    jobs = [(number, kind, way, folder, compare) for number, (kind, way) in enumerate((kind, way) for way in WAYS for kind in KINDS)]
    try:
        wait(application, APPLICATION, folder / "answers")
        with ProcessPoolExecutor(max(1, min(12, os.cpu_count() // 4)), multiprocessing.get_context("fork")) as pool:
            # On a busy machine a server is still starting when it gives back what that has needed.
            alone = {job[0]: look(job) for job in jobs if job[1] in ("start", "first")}
            seen = list(pool.map(look, [job for job in jobs if job[0] not in alone]))
            seen = [alone[job[0]] if job[0] in alone else seen.pop(0) for job in jobs]
    finally:
        end(application)
        application.wait(60)
    data = (apart / "jetgate").read_bytes()
    first, size, number = struct.unpack_from("<Q", data, 0x20)[0], *struct.unpack_from("<HH", data, 0x36)
    headers = [struct.unpack_from("<IIQQQQQQ", data, first + index * size) for index in range(number)]
    parts = [(part[2], part[3], part[5]) for part in headers if part[0] == 1]
    found = []
    for things in contents(apart, tool):
        starts, needed, sizes = [one[0] for one in things], collections.defaultdict(set), {}
        for (_, kind, (rules, more), *_), places in zip(jobs, seen, strict=True):
            for place in places:
                # The first and the last page of a part may hold the end of another one.
                address = next(place - offset + at for offset, at, length in parts if offset // PAGE * PAGE <= place < offset + length)
                index = bisect.bisect(starts, address + PAGE - 1) - 1
                while index >= 0 and things[index][0] + things[index][1] > address:
                    needed[things[index][2]].add((kind, rules != "rules off", more != OLD))
                    sizes[things[index][2]] = things[index][1]
                    index -= 1
        picked = collections.defaultdict(set)
        for name in list(needed):
            if isinstance(name, str) and (version := VERSIONS.fullmatch(name)):
                picked[version[1]] |= needed[name]
        for _, size, name in things:
            if isinstance(name, str) and (version := VERSIONS.fullmatch(name)) and version[1] in picked:
                needed[name] |= picked[version[1]]
                sizes[name] = size
        found.append((needed, sizes))
    (functions, sizes), (constants, more) = found
    known = {name: place for place, name in enumerate(before)}
    # Each of these would bring in 64 KB of its own. Together they lie in a piece that is there anyway.
    everything = contents(apart, tool)[0]
    rare = {name: size for _, size, name in everything if is_rare(name, size, functions)}
    places = {**{name: rank(functions[name]) for name in functions}, **dict.fromkeys(rare, BETWEEN)}
    busy = {name for name, place in places.items() if place < BEHIND}
    for beside, place in ((thrown_away(data, headers, parts, everything, busy), BETWEEN), (called(data, parts, everything, busy), BEHIND)):
        for name, size in beside.items():
            if places.get(name, 9) == 9:
                places[name], rare[name] = place, size
    front = sorted(places, key=lambda name: (places[name], known.get(name, len(known)), rare.get(name) or sizes[name]))
    (folder / "order.txt").write_text("\n".join([*front, *(name for name in before if name not in places)]) + "\n")
    lines = []
    # All texts of the program are one constant, and a large one. In the middle it would part what belongs together.
    places = {one: BEHIND if more[one] > 65536 else rank(constants[one]) for one in constants}
    for file, section in sorted(constants, key=lambda one: (places[one], more[one])):
        archive = re.fullmatch(r"(.*)\((.*)\)", file)
        file = "*" if file == "<internal>" else f"*{archive[1]}:{archive[2]}" if archive else f"*{file}"
        lines.append(f"    {file}({section})")
    inside = "\n".join(dict.fromkeys(lines))
    text = f"SECTIONS\n{{\n  .rodata.first : ALIGN(65536)\n  {{\n{inside}\n  }}\n}}\nINSERT BEFORE .rodata;\n"
    # The jumps to the functions that the C library picks. Every request needs them, and they would lie behind everything else. They must
    # not begin with a new piece: that leaves a hole in the addresses, and then the system does not take back what lies behind it.
    text += "SECTIONS\n{\n  .iplt : { *(.iplt) }\n}\nINSERT BEFORE .text;\n"
    (folder / "constants.ld").write_text(text if lines else "")
    print(f"Used: {sum(sizes.values()) >> 10} KB of functions, {sum(more.values()) >> 10} KB of constants.")
