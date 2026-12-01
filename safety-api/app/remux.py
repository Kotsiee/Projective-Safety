"""The video remux (N3): the first video stream and first audio stream in a fresh container, metadata gone.

No re-encode (`-c copy`), so the packets are the uploaded ones. Input and output exist only on tmpfs, in one
temporary directory: removed here on any failure, and by the caller once the answer has been sent.
"""

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from app.screen import Refused, ffmpeg_version

# Local files through the mov and matroska demuxers only: no playlists, concat or network protocols, and no GIF
# (it publishes as a still). The same rule as /screen/video, less the gif demuxer.
_INPUT = ["-protocol_whitelist", "file", "-format_whitelist", "mov,matroska"]
_MOV_FAMILY, _MATROSKA_FAMILY = "mov,mp4,m4a,3gp,3g2,mj2", "matroska,webm"  # ffprobe's format_name per demuxer
_WEBM_CODECS = {"video": {"vp8", "vp9", "av1"}, "audio": {"opus", "vorbis"}}

# What the muxers write on their own once `-map_metadata -1` and `-fflags +bitexact` have dropped the rest
# (ffmpeg 7.1, README "Video remux"): MP4/MOV brands, Matroska's fixed muxing-app name and, per stream, the
# default handler names, MP4's `und` language, the sample-entry vendor and Matroska's DURATION. Any other tag,
# or another value, means something survived, and the remux is refused rather than answered.
_FORMAT_TAGS = {
    "major_brand": re.compile(r"[A-Za-z0-9 ]{4}"),
    "minor_version": re.compile(r"\d{1,10}"),
    "compatible_brands": re.compile(r"(?:[A-Za-z0-9 ]{4}){1,16}"),
    "encoder": re.compile(r"Lavf"),  # Matroska's mandatory MuxingApp; bitexact drops the version
}
_STREAM_TAGS = {
    "language": re.compile(r"und"),
    "handler_name": re.compile(r"VideoHandler|SoundHandler"),
    "vendor_id": re.compile(r"\[0\]\[0\]\[0\]\[0\]|FFMP"),  # MOV's video sample entry names its writer
    "DURATION": re.compile(r"\d{1,9}:\d{2}:\d{2}\.\d{9}"),
}

_NOT_VIDEO = Refused(415, "unsupported_media_type", "Only MP4/MOV or Matroska/WebM video is remuxed.", False)
_NO_VIDEO = Refused(415, "unsupported_media_type", "No video stream to remux.", False)
_UNCHECKED = Refused(415, "unsupported_media_type", "The remuxed file did not pass its check.", False)
_TIMED_OUT = Refused(503, "engine_unavailable", "The remux timed out.", True)
_NO_SCRATCH = Refused(503, "engine_unavailable", "No scratch space to remux the video.", True)
_PROBE_S = 15
# Only the facts the container choice needs: no tag text from the upload is read.
_CHOICE_FACTS = (
    "format=format_name:format_tags=major_brand:stream=codec_type,codec_name:stream_disposition=attached_pic"
)


@dataclass(frozen=True)
class Container:
    muxer: str
    content_type: str
    family: str
    options: tuple[str, ...] = ()


# +faststart puts the moov atom before mdat, so a player can start before the whole file has arrived.
MP4 = Container("mp4", "video/mp4", _MOV_FAMILY, ("-movflags", "+faststart"))
MOV = Container("mov", "video/quicktime", _MOV_FAMILY, ("-movflags", "+faststart"))
WEBM = Container("webm", "video/webm", _MATROSKA_FAMILY)
MATROSKA = Container("matroska", "video/x-matroska", _MATROSKA_FAMILY)


@dataclass(frozen=True)
class Remuxed:
    """A checked output: the file, its Content-Type and hash, ffmpeg's version, and the directory to remove."""

    path: Path
    content_type: str
    sha256: str
    version: str
    workdir: Path


def _run(args: list[str], deadline: float, failure: Refused, cap: float | None = None) -> bytes:
    """Run ffmpeg or ffprobe inside the remux's budget. stderr only ever decides the error; it is never logged."""
    left = deadline - time.perf_counter()
    if left <= 0:
        raise _TIMED_OUT
    try:
        # Fixed binaries and our own temp paths; no shell.
        done = subprocess.run(  # noqa: S603
            args, capture_output=True, timeout=left if cap is None else min(cap, left), check=False
        )
    except subprocess.TimeoutExpired:
        raise _TIMED_OUT from None
    except OSError:
        raise Refused(503, "engine_unavailable", f"{args[0]} is unavailable.", True) from None
    if done.returncode:
        # A full tmpfs is the node's problem, not the upload's: retryable, never a 415.
        raise _NO_SCRATCH if b"No space left on device" in done.stderr else failure
    return done.stdout


def _probe(path: Path, deadline: float, failure: Refused, *show: str) -> dict:
    out = _run(["ffprobe", "-v", "error", *_INPUT, *show, "-of", "json", str(path)], deadline, failure, _PROBE_S)
    try:
        return json.loads(out.decode(errors="replace"))
    except ValueError:
        raise failure from None


def _is_video(stream: dict) -> bool:
    # `0:V` in ffmpeg's terms: a video stream that is not cover art.
    return stream.get("codec_type") == "video" and not stream.get("disposition", {}).get("attached_pic")


def container_for(probe: dict) -> Container:
    """The input's own container family: MP4 or MOV by its brand, WebM when its codecs allow it, else Matroska."""
    streams, fmt = probe.get("streams", []), probe.get("format", {})
    video = next((s for s in streams if _is_video(s)), None)
    if video is None:
        raise _NO_VIDEO
    audio = next((s for s in streams if s.get("codec_type") == "audio"), None)
    if fmt.get("format_name") == _MOV_FAMILY:
        return MOV if fmt.get("tags", {}).get("major_brand") == "qt  " else MP4
    if fmt.get("format_name") == _MATROSKA_FAMILY:
        webm = video.get("codec_name") in _WEBM_CODECS["video"] and (
            audio is None or audio.get("codec_name") in _WEBM_CODECS["audio"]
        )
        return WEBM if webm else MATROSKA
    raise _NOT_VIDEO


def _only(tags: dict, allowed: dict[str, re.Pattern]) -> bool:
    return all(key in allowed and allowed[key].fullmatch(str(value)) for key, value in tags.items())


def check(probe: dict, box: Container) -> None:
    """The re-sniff: the expected family, one video stream, at most one audio stream, and only allowlisted tags."""
    streams, fmt = probe.get("streams", []), probe.get("format", {})
    if (
        fmt.get("format_name") != box.family
        or (box.family == _MOV_FAMILY and (fmt.get("tags", {}).get("major_brand") == "qt  ") != (box is MOV))
        or [s.get("codec_type") for s in streams] not in (["video"], ["video", "audio"])
        or not _is_video(streams[0])
        or probe.get("chapters")
        or not _only(fmt.get("tags", {}), _FORMAT_TAGS)
        or not all(_only(s.get("tags", {}), _STREAM_TAGS) for s in streams)
    ):
        raise _UNCHECKED


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as body:
        while chunk := body.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def remux(src: BinaryIO, deadline: float) -> Remuxed:
    """Remux an upload into its own container family. The caller removes `workdir` once the answer is sent."""
    version = ffmpeg_version()  # ffmpeg missing: a 503 before any work
    try:
        work = Path(tempfile.mkdtemp(prefix="remux-"))
    except OSError:
        raise _NO_SCRATCH from None
    try:
        source = work / "in"
        try:
            with source.open("wb") as copy:
                shutil.copyfileobj(src, copy)
        except OSError:  # tmpfs full under concurrent uploads
            raise _NO_SCRATCH from None
        box = container_for(_probe(source, deadline, _NOT_VIDEO, "-show_entries", _CHOICE_FACTS))
        output = work / f"out.{box.muxer}"
        _run(
            ["ffmpeg", "-nostdin", "-v", "error", *_INPUT, "-i", str(source), "-map", "0:V:0", "-map", "0:a:0?"]
            + ["-map_metadata", "-1", "-map_chapters", "-1", "-fflags", "+bitexact", "-c", "copy", *box.options]
            + ["-f", box.muxer, str(output)],
            deadline,
            _NOT_VIDEO,  # the demuxer accepted it but the streams don't fit its family's muxer
        )
        source.unlink()  # halves the tmpfs this request holds while the answer streams
        check(_probe(output, deadline, _UNCHECKED, "-show_format", "-show_streams", "-show_chapters"), box)
        return Remuxed(output, box.content_type, _sha256(output), version, work)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
