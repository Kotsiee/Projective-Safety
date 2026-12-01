"""NudeNet + OCR publication gate (EPI §6.3). Frames live in memory or on tmpfs only, and never outlive the call."""

import base64
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from functools import cache
from importlib.metadata import version as package_version
from io import BytesIO
from pathlib import Path
from typing import BinaryIO, Literal

import numpy as np
import regex as presidio_regex  # Presidio's engine at its version: "compiles here" means "compiles there"
from PIL import Image
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator


class Refused(Exception):
    """A typed failure. Its args are (status, code, message, retryable), as app.errors.error takes them."""


# NudeNet 3.4's fixed label set (nudenet/nudenet.py `__labels`).
NUDENET_LABELS = frozenset(
    {
        "FEMALE_GENITALIA_COVERED",
        "FACE_FEMALE",
        "BUTTOCKS_EXPOSED",
        "FEMALE_BREAST_EXPOSED",
        "FEMALE_GENITALIA_EXPOSED",
        "MALE_BREAST_EXPOSED",
        "ANUS_EXPOSED",
        "FEET_EXPOSED",
        "BELLY_COVERED",
        "FEET_COVERED",
        "ARMPITS_COVERED",
        "ARMPITS_EXPOSED",
        "FACE_MALE",
        "BELLY_EXPOSED",
        "MALE_GENITALIA_EXPOSED",
        "ANUS_COVERED",
        "FEMALE_BREAST_COVERED",
        "BUTTOCKS_COVERED",
    }
)
# Presidio's built-ins. Projective's own recognisers never live on the node: the app sends them per request
# (Decision #345 (d)), and also runs ocr_text through Tier 1/2.
OCR_ENTITIES = frozenset({"EMAIL_ADDRESS", "PHONE_NUMBER", "URL", "CREDIT_CARD", "IBAN_CODE", "CRYPTO"})


def parse_thresholds(raw: str, extra_entities: frozenset[str] = frozenset()) -> dict[str, float]:
    """A moderation_image_thresholds map (env or per request): known labels only, each from 0 to 1."""
    value = json.loads(raw)
    if (
        not isinstance(value, dict)
        or value.keys() - NUDENET_LABELS - OCR_ENTITIES - extra_entities
        or not all(type(v) in (int, float) and 0 <= v <= 1 for v in value.values())
    ):
        raise ValueError("Thresholds map known NudeNet labels or OCR entity types to numbers from 0 to 1.")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Pattern(_Strict):
    name: str
    regex: str
    score: float = Field(ge=0, le=1)

    @field_validator("regex")
    @classmethod
    def _compiles(cls, value: str) -> str:
        # Presidio answers a pattern it can't compile with a 500, which the app would retry forever.
        try:
            presidio_regex.compile(value, presidio_regex.DOTALL | presidio_regex.MULTILINE | presidio_regex.IGNORECASE)
        except presidio_regex.error:
            raise ValueError("the pattern does not compile") from None
        return value


class _Recognizer(_Strict):
    """A Presidio pattern recogniser, the contract's AdHocRecognizer."""

    name: str
    supported_language: Literal["en"]  # the OCR text is analysed as English
    supported_entity: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,63}$")
    patterns: list[_Pattern] = Field(min_length=1)
    context: list[str] = []


_RECOGNIZERS = TypeAdapter(list[_Recognizer])


# EPI §6.3 policy. A label left out is ignored, so covered and face labels never flag.
THRESHOLDS = (
    parse_thresholds(os.environ["MODERATION_IMAGE_THRESHOLDS"])
    if os.environ.get("MODERATION_IMAGE_THRESHOLDS")
    else {
        "FEMALE_GENITALIA_EXPOSED": 0.45,
        "MALE_GENITALIA_EXPOSED": 0.45,
        "ANUS_EXPOSED": 0.45,
        "FEMALE_BREAST_EXPOSED": 0.60,
        "BUTTOCKS_EXPOSED": 0.60,
        **dict.fromkeys(("EMAIL_ADDRESS", "PHONE_NUMBER", "URL", "CREDIT_CARD", "IBAN_CODE"), 0.60),
    }
)


def request_policy(thresholds_json: str | None, recognizers_json: str | None) -> tuple[dict[str, float], list[dict]]:
    """The request's thresholds (#345 (e)) and ad hoc recognisers (#345 (d)), else the node's defaults.

    Raises ValueError with a message that never echoes the request.
    """
    try:
        recognizers = _RECOGNIZERS.validate_json(recognizers_json) if recognizers_json else []
    except ValidationError:
        raise ValueError(
            "`ad_hoc_recognizers` must be English Presidio pattern recognisers whose regexes compile."
        ) from None
    entities = frozenset(r.supported_entity for r in recognizers)
    if entities & NUDENET_LABELS:
        raise ValueError("An ad hoc recogniser can't claim a NudeNet label.")
    try:
        limits = parse_thresholds(thresholds_json, entities) if thresholds_json else THRESHOLDS
    except ValueError:
        raise ValueError("`moderation_image_thresholds` must map known labels or entity types to 0–1.") from None
    if entities - limits.keys():  # otherwise a recogniser the app sent would silently never count
        raise ValueError("Every ad hoc recogniser's entity needs a threshold in `moderation_image_thresholds`.")
    return limits, [r.model_dump() for r in recognizers]


FRAME_EVERY_S = float(os.environ.get("FRAME_EVERY_S", "2"))  # ruling T2: one frame per 2 s
MAX_FRAMES = int(os.environ.get("MAX_FRAMES", "30"))  # ruling T2: at most 30, the first and last always
if FRAME_EVERY_S <= 0 or MAX_FRAMES < 2:
    raise RuntimeError("FRAME_EVERY_S must be positive and MAX_FRAMES at least 2 (the first and last frame)")
MAX_IMAGE_PIXELS = int(os.environ.get("MAX_IMAGE_PIXELS", str(4096 * 4096)))
LONGEST_EDGE = 1280
ANALYZER_URL = "http://presidio-analyzer:3000/analyze"
# Local files through these demuxers only: no playlists, concat or network protocols (the ffmpeg HLS file-read class).
_FFMPEG_INPUT = ["-protocol_whitelist", "file", "-format_whitelist", "mov,matroska,gif"]
_UNDECODABLE = Refused(415, "unsupported_media_type", "The bytes are not a decodable image or video.", False)
_TIMED_OUT = Refused(503, "engine_unavailable", "Screening timed out.", True)


def _run(args: list[str], timeout: float, failure: Refused, stdin: bytes | None = None) -> bytes:
    try:
        # Fixed binaries and our own temp paths; no shell.
        done = subprocess.run(args, input=stdin, capture_output=True, timeout=timeout, check=False)  # noqa: S603
    except subprocess.TimeoutExpired:
        raise _TIMED_OUT from None
    except OSError:
        raise Refused(503, "engine_unavailable", f"{args[0]} is unavailable.", True) from None
    if done.returncode:
        raise failure
    return done.stdout


def decode_image(data: bytes) -> Image.Image:
    """Re-decode a PNG/WebP still with Pillow, refusing pixel bombs and animations before any pixel is decoded."""
    try:
        image = Image.open(BytesIO(data), formats=["PNG", "WEBP"])
        if image.width * image.height > MAX_IMAGE_PIXELS:
            raise Refused(413, "payload_too_large", "The image exceeds the pixel limit.", False)
        if getattr(image, "n_frames", 1) > 1:
            raise Refused(415, "unsupported_media_type", "An animated image goes to /screen/video.", False)
        image.load()
    except Refused:
        raise
    except Image.DecompressionBombError:
        raise Refused(413, "payload_too_large", "The image exceeds the pixel limit.", False) from None
    except Exception:  # hostile bytes can make a decoder raise anything
        raise _UNDECODABLE from None
    image = image.convert("RGB")
    image.thumbnail((LONGEST_EDGE, LONGEST_EDGE))
    return image


def still_frames(src: BinaryIO) -> list[Image.Image]:
    return [decode_image(src.read())]


def interval_s(duration_s: float) -> float:
    """Seconds between samples: ruling T2's density, spread wider so a long video still ends inside MAX_FRAMES."""
    # Room for MAX_FRAMES - 1 ticks plus the last frame, with half a tick of slack against float rounding.
    return max(FRAME_EVERY_S, duration_s / (MAX_FRAMES - 1.5))


def sample_frames(src: BinaryIO) -> list[Image.Image]:
    """Sample a video or GIF with ffmpeg on tmpfs: one frame per interval from the first, then the last."""
    with tempfile.TemporaryDirectory() as work:
        video = Path(work) / "in"
        try:
            with video.open("wb") as out:
                shutil.copyfileobj(src, out)
        except OSError:  # tmpfs full under concurrent uploads
            raise Refused(503, "engine_unavailable", "No scratch space to screen the video.", True) from None
        probe = json.loads(
            _run(
                ["ffprobe", "-v", "error", *_FFMPEG_INPUT, "-select_streams", "v:0", "-of", "json"]
                + ["-show_entries", "stream=width,height:format=duration", str(video)],
                15,
                _UNDECODABLE,
            )
        )
        stream = (probe.get("streams") or [{}])[0]
        if "width" not in stream or "duration" not in probe.get("format", {}):
            # An unknown duration can't be spread across, and sampling only the start would let the rest through.
            raise Refused(415, "unsupported_media_type", "No video stream with a known duration.", False)
        if stream["width"] * stream["height"] > MAX_IMAGE_PIXELS:
            raise Refused(413, "payload_too_large", "The video exceeds the pixel limit.", False)
        every = interval_s(float(probe["format"]["duration"]))
        fit = f"scale='min(iw,{LONGEST_EDGE})':'min(ih,{LONGEST_EDGE})':force_original_aspect_ratio=decrease"
        ffmpeg = ["ffmpeg", "-nostdin", "-v", "error", *_FFMPEG_INPUT]
        _run(
            [*ffmpeg, "-i", str(video), "-map", "0:v:0", "-vf", f"fps=fps=1/{every:.6f},{fit}"]
            + ["-frames:v", str(MAX_FRAMES - 1), str(Path(work) / "f%03d.png")],
            50,
            _UNDECODABLE,
        )
        # The fps filter never emits a tail shorter than one interval, so the last frame gets its own pass:
        # decode only the final 3 s and keep overwriting one file.
        last = Path(work) / "last.png"
        _run(
            [*ffmpeg, "-sseof", "-3", "-i", str(video), "-map", "0:v:0", "-vf", fit, "-update", "1", str(last)],
            20,
            _UNDECODABLE,
        )
        ticks = sorted(Path(work).glob("f*.png"))
        if not ticks or not last.exists():
            raise _UNDECODABLE
        return [decode_image(path.read_bytes()) for path in [*ticks, last]]


@cache
def _detector():
    from nudenet import NudeDetector  # onnxruntime + OpenCV: loaded once per worker, not at import

    return NudeDetector()


def detect(frame: Image.Image, thresholds: dict[str, float]) -> dict[str, float]:
    """NudeNet labels at or over their threshold, each with its best score."""
    bgr = np.ascontiguousarray(np.asarray(frame)[:, :, ::-1])  # what NudeNet's own file path reads: OpenCV BGR
    best: dict[str, float] = {}
    for found in _detector().detect(bgr):
        label, score = found["class"], found["score"]
        if label in thresholds and score >= thresholds[label]:
            best[label] = max(best.get(label, 0.0), score)
    return best


def ocr(frame: Image.Image) -> str:
    png = BytesIO()
    frame.save(png, "PNG")
    failure = Refused(503, "engine_unavailable", "OCR failed.", True)
    return (
        _run(["tesseract", "stdin", "stdout", "--psm", "11"], 10, failure, png.getvalue())
        .decode(errors="replace")
        .strip()
    )


def text_entities(text: str, thresholds: dict[str, float], recognizers: Sequence[dict] = ()) -> dict[str, float]:
    """Presidio entities in the OCR text at or over their threshold: types and scores only, never the text."""
    body = {"text": text, "language": "en", "entities": list(thresholds), "score_threshold": min(thresholds.values())}
    if recognizers:
        body["ad_hoc_recognizers"] = list(recognizers)
    request = urllib.request.Request(
        ANALYZER_URL, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - a fixed internal http URL
            results = json.load(response)
    except urllib.error.HTTPError as refused:
        if 400 <= refused.code < 500:  # the request's own recognisers (say, a bad regex): retrying can't help
            raise Refused(400, "invalid_request", "The analyzer refused the request's recognisers.", False) from None
        raise Refused(503, "engine_unavailable", "The text analyzer is unavailable.", True) from None
    except (OSError, ValueError):  # URLError and timeouts are OSErrors; bad JSON is a ValueError
        raise Refused(503, "engine_unavailable", "The text analyzer is unavailable.", True) from None
    best: dict[str, float] = {}
    for found in results:
        entity, score = found["entity_type"], found["score"]
        if entity in thresholds and score >= thresholds[entity]:
            best[entity] = max(best.get(entity, 0.0), score)
    return best


def screen(
    frames: list[Image.Image], deadline: float, limits: dict[str, float] = THRESHOLDS, recognizers: Sequence[dict] = ()
) -> dict:
    """Screen every frame against `limits`, from request_policy. The worst frame decides."""
    nsfw = {label: v for label, v in limits.items() if label in NUDENET_LABELS}
    ocr_entities = {entity: v for entity, v in limits.items() if entity not in NUDENET_LABELS}
    categories, entities, ocr_text = [], [], []
    for index, frame in enumerate(frames):
        if time.perf_counter() > deadline:
            raise _TIMED_OUT
        categories += [{"label": k, "score": round(v, 4), "frame": index} for k, v in detect(frame, nsfw).items()]
        text = ocr(frame)
        ocr_text.append(text)
        if text and ocr_entities:
            found = text_entities(text, ocr_entities, recognizers)
            entities += [{"entity_type": k, "score": round(v, 4), "frame": index} for k, v in found.items()]
    return {
        "verdict": "flagged" if categories or entities else "clean",
        "scores": {"frames": len(frames), "categories": categories, "text_entities": entities},
        "ocr_text": ocr_text,
        "model": "nudenet+ocr",
    }


RETURN_FRAMES = "webp"  # the one `return_frames` value: the sampled frames, as WebP
FRAME_QUALITY = 80


def encode_frames(frames: list[Image.Image]) -> list[str]:
    """The frames the node screened, each a base64 WebP, for the app's hosted check (T&S SN4).

    Answered once and never kept: the app sends exactly this set to its hosted classifier and drops it.
    """
    out = []
    for frame in frames:
        webp = BytesIO()
        frame.save(webp, "WEBP", quality=FRAME_QUALITY, method=4)
        out.append(base64.b64encode(webp.getvalue()).decode("ascii"))
    return out


_NO_VERSION = Refused(503, "engine_unavailable", "An engine version is unreadable.", True)


@cache
def ffmpeg_version() -> str:
    """ffmpeg's version (ffprobe ships in the same package): in a verdict's `version` and the remux's header."""
    return _run(["ffmpeg", "-version"], 5, _NO_VERSION).split()[2].decode()


@cache
def versions() -> dict[str, str]:
    """Every component that produced a verdict, for auditing a disputed refusal."""
    return {
        "nudenet": f"{package_version('nudenet')}/320n",
        "tesseract": _run(["tesseract", "--version"], 5, _NO_VERSION).split()[1].decode(),
        "ffmpeg": ffmpeg_version(),
    }
