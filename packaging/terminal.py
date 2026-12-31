"""Runs a command in a terminal of its own and answers it: terminal.py "TEXT=>KEYS"... -- COMMAND...

Waits for each TEXT, then presses KEYS, in which \\r and \\x1b work as in Python. Prints what the terminal has shown without the colors, and
ends with the code of the command. SIZE=20x60 makes another one. It is 1 if a TEXT has not come, or if the terminal does not show what somebody types after that.
"""

import fcntl
import os
import pty
import re
import select
import struct
import sys
import termios
import time

at = sys.argv.index("--")
steps = [step.split("=>", 1) for step in sys.argv[1:at]]
process, terminal = pty.fork()
if process == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execvp(sys.argv[at + 1], sys.argv[at + 1 :])
fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", *map(int, os.environ.get("SIZE", "40x110").split("x")), 0, 0))
shown, seen, end = b"", 0, time.time() + 120
while time.time() < end:
    if select.select([terminal], [], [], 0.1)[0]:
        try:
            part = os.read(terminal, 65536)
        except OSError:
            break
        shown += part
    if steps and (place := shown.find(steps[0][0].encode(), seen)) >= 0:
        # As a person does it: what comes after the question is there before the answer.
        time.sleep(0.2)
        seen = place + len(steps[0][0])
        os.write(terminal, steps.pop(0)[1].encode().decode("unicode_escape").encode())
code = os.waitstatus_to_exitcode(os.waitpid(process, 0)[1])
if os.environ.get("RAW"):
    sys.stdout.buffer.write(shown)
else:
    print(re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", shown.decode()).replace("\r\n", "\n"))
if steps:
    sys.exit(f"This has not come: {steps[0][0]}")
sys.exit(code)
