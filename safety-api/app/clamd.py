"""clamd over TCP on the internal network: INSTREAM scans and VERSION (EPI §6.4). Bytes pass through, never stored."""

import asyncio
import os
import struct
from collections.abc import AsyncIterable
from datetime import datetime

HOST = os.environ.get("CLAMD_HOST", "clamav")
PORT = int(os.environ.get("CLAMD_PORT", "3310"))
SCAN_TIMEOUT_S = 50  # under the gateway's 60 s /scan/file timeout, so the caller gets this node's typed 503
LARGE_SCAN_TIMEOUT_S = 870  # under the gateway's 900 s /scan/large timeout: a 2 GiB file streams, then scans
VERSION_TIMEOUT_S = 2
MACROS = "Heuristics.OLE2.ContainsMacros"  # .VBA and .XLM, raised by AlertOLE2Macros (ruling AV-5)
ENCRYPTED = "Heuristics.Encrypted."  # .Zip, .RAR, .7Zip, .PDF, ...: raised by AlertEncrypted (Projective #662)
LIMITS_EXCEEDED = "Heuristics.Limits.Exceeded"  # raised by AlertExceedsMax: part of the input went unscanned


class ClamdUnavailable(Exception):
    """clamd is down, timed out, or answered with an error."""


class StreamTooLarge(Exception):
    """The stream passed clamd's StreamMaxLength or the node's MAX_UPLOAD_BYTES."""


async def scan(chunks: AsyncIterable[bytes], timeout: float = SCAN_TIMEOUT_S) -> str | None:
    """Stream the chunks through zINSTREAM. Returns the matched signature, or None when clean."""
    reply = await _call(b"zINSTREAM\0", chunks, timeout)
    if reply == "stream: OK":
        return None
    if reply.startswith("stream: ") and reply.endswith(" FOUND"):
        return reply.removeprefix("stream: ").removesuffix(" FOUND")
    if reply.startswith("INSTREAM size limit exceeded"):
        raise StreamTooLarge
    raise ClamdUnavailable(reply)


async def version() -> dict[str, str]:
    """The engine and signature versions that answer scans right now."""
    return parse_version(await _call(b"zVERSION\0", None, VERSION_TIMEOUT_S))


def parse_version(reply: str) -> dict[str, str]:
    """`ClamAV 1.5.4/27806/Wed Oct 29 03:12:00 2026` → versions. clamd prints local time; the container runs UTC."""
    try:
        engine, db_version, db_time = reply.removeprefix("ClamAV ").split("/")
        at = datetime.strptime(db_time, "%a %b %d %H:%M:%S %Y")
    except ValueError as e:
        raise ClamdUnavailable(reply) from e  # no signature database loaded
    return {"clamav": engine, "db_version": db_version, "db_time": at.strftime("%Y-%m-%dT%H:%M:%SZ")}


async def _call(command: bytes, chunks: AsyncIterable[bytes] | None, timeout: float) -> str:
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(HOST, PORT)
            try:
                writer.write(command)
                await writer.drain()
                if chunks is not None:
                    await _stream(writer, chunks)
                return (await reader.readuntil(b"\0"))[:-1].decode()
            finally:
                writer.close()
    except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as e:
        raise ClamdUnavailable from e


async def _stream(writer: asyncio.StreamWriter, chunks: AsyncIterable[bytes]) -> None:
    """INSTREAM framing: 4-byte big-endian length before each chunk, a zero length to end."""
    try:
        async for chunk in chunks:
            if chunk:  # an empty chunk would be read as the terminator
                writer.write(struct.pack(">I", len(chunk)) + chunk)
                await writer.drain()
        writer.write(struct.pack(">I", 0))
        await writer.drain()
    except ConnectionError:
        # clamd hung up mid-stream at its size limit; the reply may lose the race with the reset (then 503).
        # MAX_UPLOAD_BYTES <= StreamMaxLength keeps this path unreachable (tests/test_clamav.py).
        pass
