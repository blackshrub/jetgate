"""The application behind each firewall. It answers 200 to every request, so any other status comes from the firewall."""

import asyncio
import contextlib

ANSWER = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nOK\n"
LONGEST = 16 << 20


async def skip_body(reader, head):
    fields = [line.partition(b":") for line in head.lower().split(b"\r\n")[1:]]
    values = {name.strip(): value.strip() for name, _, value in fields}
    if b"chunked" not in values.get(b"transfer-encoding", b""):
        await reader.readexactly(int(values.get(b"content-length", b"0")))
        return
    while size := int((await reader.readuntil(b"\r\n")).split(b";")[0], 16):
        await reader.readexactly(size + 2)
    while await reader.readuntil(b"\r\n") != b"\r\n":
        pass


async def serve(reader, writer):
    # The client may leave at any time, also in the middle of a request.
    with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError, ValueError):
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            await skip_body(reader, head)
            writer.write(ANSWER[:-3] if head.startswith(b"HEAD ") else ANSWER)
            await writer.drain()
    writer.close()


async def main():
    server = await asyncio.start_server(serve, "0.0.0.0", 8000, limit=LONGEST, backlog=1024)
    await server.serve_forever()


asyncio.run(main())
