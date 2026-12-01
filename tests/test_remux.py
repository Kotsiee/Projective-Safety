"""The video remux (N3): one video and one audio stream in a fresh container, every tag dropped, nothing re-encoded."""

import hashlib
import io
import json
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
from app import remux, screen
from app.main import app
from fastapi.testclient import TestClient

FIXTURES = Path(__file__).parent / "fixtures"
client = TestClient(app)
needs_ffmpeg = pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs ffmpeg (runs in the safety-api image)")
# Values the inputs carry that must not survive anywhere in the output's bytes: GPS, capture date, device, the
# device's handler name, subtitle text, and the timecode and subtitle tracks' sample entries.
LEAKS = [b"51.5074", b"2026-11-01", b"Apple", b"iPhone", b"Core Media", b"CALL 07700", b"SECRET", b"tmcd", b"tx3g"]
# What the mp4 muxer writes itself under -fflags +bitexact: its brands, nothing else.
MP4_TAGS = {"major_brand": "isom", "minor_version": "512", "compatible_brands": "isomiso2avc1mp41"}


def post(fixture, purpose="showcase", headers=None):
    data = fixture if isinstance(fixture, bytes) else (FIXTURES / fixture).read_bytes()
    return client.post("/remux/video", files={"video": ("clip.mp4", data)}, data={"purpose": purpose}, headers=headers)


def error_of(response):
    body = response.json()
    assert set(body) == {"error", "message", "retryable"}
    return body["error"]


def probe(path: Path, *show: str) -> dict:
    args = ["ffprobe", "-v", "error", *show, "-of", "json", str(path)]
    return json.loads(subprocess.run(args, capture_output=True, check=True).stdout)


def saved(tmp_path: Path, data: bytes, name: str = "out") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def packets(path: Path, stream: str) -> list[dict]:
    """Every packet of one stream: its bytes' hash, size, flags, duration and timing from the first packet.

    Timing is relative because Matroska can't start below zero: when the audio's priming starts at -23 ms, ffmpeg
    shifts every stream by the same 23 ms, which keeps A/V sync and leaves each packet as it was.
    """
    entries = "packet=pts,dts,duration,size,flags,data_hash"
    found = probe(path, "-select_streams", stream, "-show_entries", entries, "-show_data_hash", "SHA256")["packets"]
    start = found[0]["pts"]
    return [p | {k: p[k] - start for k in ("pts", "dts") if k in p} for p in found]


def top_level_boxes(data: bytes) -> list[str]:
    boxes, offset = [], 0
    while offset + 8 <= len(data):
        size, kind = struct.unpack(">I4s", data[offset : offset + 8])
        if size == 1:
            size = struct.unpack(">Q", data[offset + 8 : offset + 16])[0]
        elif size == 0:
            size = len(data) - offset
        if size < 8:
            break
        boxes.append(kind.decode("latin-1"))
        offset += size
    return boxes


@pytest.fixture
def workdirs(monkeypatch, tmp_path):
    """Every temporary directory the remux makes, so a test can check it is gone."""
    made, real = [], tempfile.mkdtemp

    def mkdtemp(prefix):
        made.append(Path(real(prefix=prefix, dir=tmp_path)))
        return str(made[-1])

    monkeypatch.setattr(remux.tempfile, "mkdtemp", mkdtemp)
    return made


@pytest.fixture(scope="module")
def phone():
    if shutil.which("ffmpeg") is None:
        pytest.skip("needs ffmpeg (runs in the safety-api image)")
    response = post("phone.mp4", headers={"X-Request-Id": "req-n3-phone"})
    assert response.status_code == 200, response.text
    return response


@needs_ffmpeg
def test_the_phone_fixture_carries_what_the_remux_must_drop():
    found = probe(FIXTURES / "phone.mp4", "-show_format", "-show_streams")
    tags = found["format"]["tags"]
    assert {"location", "com.apple.quicktime.location.ISO6709", "creation_time", "make", "model"} <= tags.keys()
    assert [s["codec_type"] for s in found["streams"]] == ["video", "video", "audio", "subtitle", "data", "data"]
    assert found["streams"][0]["tags"]["handler_name"] == "Core Media Video"
    boxes = top_level_boxes((FIXTURES / "phone.mp4").read_bytes())
    assert boxes.index("mdat") < boxes.index("moov")  # so the faststart test proves the remux moved it


@needs_ffmpeg
def test_the_remux_keeps_the_first_video_and_audio_streams_and_no_tag(phone, tmp_path):
    found = probe(saved(tmp_path, phone.content), "-show_format", "-show_streams", "-show_chapters")
    assert found["format"]["format_name"].startswith("mov,mp4")
    assert found["format"]["tags"] == MP4_TAGS
    video, audio = found["streams"]  # the second video stream, the subtitle and both tmcd streams are gone
    assert (video["codec_type"], video["codec_name"], video["width"]) == ("video", "h264", 320)  # the first one
    assert (audio["codec_type"], audio["codec_name"]) == ("audio", "aac")
    assert video["tags"] == {"language": "und", "handler_name": "VideoHandler", "vendor_id": "[0][0][0][0]"}
    assert audio["tags"] == {"language": "und", "handler_name": "SoundHandler", "vendor_id": "[0][0][0][0]"}
    assert found["chapters"] == []
    assert [leak for leak in LEAKS if leak in phone.content] == []


@needs_ffmpeg
def test_the_video_and_audio_packets_are_unchanged(phone, tmp_path):
    out = saved(tmp_path, phone.content)
    assert packets(out, "v:0") == packets(FIXTURES / "phone.mp4", "v:0")
    assert packets(out, "a:0") == packets(FIXTURES / "phone.mp4", "a:0")


@needs_ffmpeg
def test_the_moov_atom_comes_before_mdat(phone):
    boxes = top_level_boxes(phone.content)
    assert boxes.index("moov") < boxes.index("mdat")


@needs_ffmpeg
def test_the_answer_carries_its_hash_request_id_version_and_time(phone):
    assert phone.headers["content-type"] == "video/mp4"
    assert phone.headers["x-content-sha256"] == hashlib.sha256(phone.content).hexdigest()
    assert phone.headers["x-request-id"] == "req-n3-phone"
    assert phone.headers["x-remux-version"] == screen.ffmpeg_version()
    assert int(phone.headers["x-remux-ms"]) >= 0


@needs_ffmpeg
def test_the_working_directory_is_gone_once_the_answer_is_sent(workdirs):
    assert post("phone.mp4").status_code == 200
    assert len(workdirs) == 1 and not workdirs[0].exists()


@pytest.fixture(scope="module")
def inputs(tmp_path_factory):
    """MOV, Matroska and WebM inputs with tags, a subtitle, an attachment and a chapter, plus an audio-only MP4."""
    if shutil.which("ffmpeg") is None:
        pytest.skip("needs ffmpeg (runs in the safety-api image)")
    work = tmp_path_factory.mktemp("inputs")
    (work / "subs.srt").write_text("1\n00:00:00,000 --> 00:00:01,000\nCALL 07700 900123\n", encoding="utf-8")
    (work / "chapters.txt").write_text(
        ";FFMETADATA1\n[CHAPTER]\nTIMEBASE=1/1000\nSTART=0\nEND=500\ntitle=SECRET chapter\n", encoding="utf-8"
    )
    av = ["-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=1", "-f", "lavfi", "-i", "sine=duration=1"]
    h264 = ["-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p", "-c:a", "aac"]
    tags = ["-metadata", "title=SECRET title", "-metadata", "location=+51.5074-000.1278/"]
    tags += ["-metadata", "creation_time=2026-11-01T10:00:00Z", "-metadata", "make=Apple", "-metadata", "model=iPhone"]
    tags += ["-metadata:s:v:0", "handler_name=Core Media Video", "-metadata:s:v:0", "title=SECRET stream"]
    made = {
        "in.mov": [*av, *h264, *tags, "-timecode", "00:00:00:00"],
        "in.mkv": [*av, "-i", str(work / "subs.srt"), "-i", str(work / "chapters.txt")]
        + ["-map", "0:v", "-map", "1:a", "-map", "2:s", "-map_chapters", "3", *h264, "-c:s", "srt", *tags]
        + ["-attach", str(work / "subs.srt"), "-metadata:s:t", "mimetype=text/plain"],
        "in.webm": [*av, "-c:v", "libvpx-vp9", "-deadline", "realtime", "-c:a", "libopus", *tags],
        "audio.mp4": ["-f", "lavfi", "-i", "sine=duration=1", "-c:a", "aac"],
    }
    for name, args in made.items():
        subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-y", *args, str(work / name)], check=True)
    return work


MOV_TAGS = {"major_brand": "qt  ", "minor_version": "512", "compatible_brands": "qt  "}
MATROSKA_TAGS = {"encoder": "Lavf"}  # Matroska's mandatory muxing-app name; bitexact drops its version


@needs_ffmpeg
@pytest.mark.parametrize(
    ("name", "content_type", "format_tags", "codecs"),
    [
        ("in.mov", "video/quicktime", MOV_TAGS, ["h264", "aac"]),
        ("in.mkv", "video/x-matroska", MATROSKA_TAGS, ["h264", "aac"]),
        ("in.webm", "video/webm", MATROSKA_TAGS, ["vp9", "opus"]),
    ],
)
def test_each_container_family_remuxes_into_itself(inputs, tmp_path, name, content_type, format_tags, codecs):
    response = post((inputs / name).read_bytes())
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == content_type
    out = saved(tmp_path, response.content)
    found = probe(out, "-show_format", "-show_streams", "-show_chapters")
    assert found["format"]["tags"] == format_tags
    assert [s["codec_name"] for s in found["streams"]] == codecs  # no subtitle, timecode or attachment
    assert found["chapters"] == []
    for stream in found["streams"]:
        assert stream.get("tags", {}).keys() <= {"handler_name", "vendor_id", "language", "DURATION"}
        assert stream.get("tags", {}).get("handler_name", "VideoHandler") in {"VideoHandler", "SoundHandler"}
    assert [leak for leak in LEAKS if leak in response.content] == []
    assert packets(out, "v:0") == packets(inputs / name, "v:0")
    if content_type == "video/quicktime":
        boxes = top_level_boxes(response.content)
        assert boxes.index("moov") < boxes.index("mdat")


@needs_ffmpeg
@pytest.mark.parametrize("fixture", [b"not a video, though it is named clip.mp4", "anim.gif"])
def test_a_text_file_or_a_gif_is_refused_with_415(fixture, workdirs):
    response = post(fixture)  # sent as clip.mp4: the name decides nothing
    assert response.status_code == 415 and error_of(response) == "unsupported_media_type"
    assert response.json()["retryable"] is False
    assert not any(d.exists() for d in workdirs)


@needs_ffmpeg
def test_a_file_without_a_video_stream_is_refused_with_415(inputs):
    response = post((inputs / "audio.mp4").read_bytes())
    assert response.status_code == 415 and error_of(response) == "unsupported_media_type"


@needs_ffmpeg
def test_ffmpeg_past_its_budget_is_a_retryable_503(monkeypatch, workdirs):
    real, budgets = subprocess.run, []

    def stalls(args, **kwargs):
        if args[0] == "ffmpeg" and "-c" in args:  # the remux itself
            budgets.append(kwargs["timeout"])
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        return real(args, **kwargs)

    monkeypatch.setattr(remux.subprocess, "run", stalls)
    response = post("phone.mp4")
    assert response.status_code == 503 and error_of(response) == "engine_unavailable"
    assert response.json()["retryable"] is True
    assert budgets and 0 < budgets[0] <= 100  # inside the route's budget, which sits inside the gateway's 110 s
    assert not any(d.exists() for d in workdirs)


def test_a_spent_budget_is_a_503_before_ffmpeg_runs(monkeypatch, workdirs):
    monkeypatch.setattr(remux, "ffmpeg_version", lambda: "test")
    monkeypatch.setattr(remux.subprocess, "run", lambda *a, **k: pytest.fail("ffmpeg ran past the deadline"))
    with pytest.raises(screen.Refused) as refused:
        remux.remux(io.BytesIO(b"video"), deadline=time.perf_counter() - 1)
    assert refused.value.args == (503, "engine_unavailable", "The remux timed out.", True)
    assert not any(d.exists() for d in workdirs)


def test_ffmpeg_missing_is_a_retryable_503(monkeypatch):
    def missing(args, **kwargs):
        raise FileNotFoundError(args[0])

    monkeypatch.setattr(remux.subprocess, "run", missing)
    screen.ffmpeg_version.cache_clear()  # read the version again, from the missing binary
    try:
        response = post("phone.mp4")
    finally:
        screen.ffmpeg_version.cache_clear()
    assert response.status_code == 503 and error_of(response) == "engine_unavailable"
    assert response.json()["retryable"] is True


@needs_ffmpeg
def test_a_tag_that_survives_is_refused_not_answered(monkeypatch, workdirs):
    monkeypatch.setattr(remux, "_STREAM_TAGS", {k: v for k, v in remux._STREAM_TAGS.items() if k != "handler_name"})
    response = post("phone.mp4")  # the re-sniff now sees a tag it doesn't allow
    assert response.status_code == 415 and error_of(response) == "unsupported_media_type"
    assert not any(d.exists() for d in workdirs)


def test_missing_file_or_unknown_purpose_is_a_typed_400():
    assert error_of(post("phone.mp4", purpose="banner")) == "invalid_request"
    assert error_of(client.post("/remux/video", data={"purpose": "showcase"})) == "invalid_request"


def _probe_of(format_name, brand=None, streams=(("video", "h264"), ("audio", "aac")), format_tags=None, tags=None):
    fmt = {"format_name": format_name, "tags": format_tags if format_tags is not None else {}}
    if brand:
        fmt["tags"].setdefault("major_brand", brand)
    return {
        "format": fmt,
        "streams": [{"codec_type": t, "codec_name": c, "disposition": {}, "tags": tags or {}} for t, c in streams],
        "chapters": [],
    }


MOV_FAMILY, MKV_FAMILY = "mov,mp4,m4a,3gp,3g2,mj2", "matroska,webm"


@pytest.mark.parametrize(
    ("probed", "box"),
    [
        (_probe_of(MOV_FAMILY, "isom"), remux.MP4),
        (_probe_of(MOV_FAMILY, "qt  "), remux.MOV),
        (_probe_of(MKV_FAMILY, streams=[("video", "vp9"), ("audio", "opus")]), remux.WEBM),
        (_probe_of(MKV_FAMILY, streams=[("video", "av1")]), remux.WEBM),
        (_probe_of(MKV_FAMILY), remux.MATROSKA),
        (_probe_of(MKV_FAMILY, streams=[("video", "vp9"), ("audio", "aac")]), remux.MATROSKA),
    ],
)
def test_the_output_keeps_the_inputs_container_family(probed, box):
    assert remux.container_for(probed) is box


def test_cover_art_alone_is_not_a_video():
    probed = _probe_of(MOV_FAMILY, "isom", streams=[("video", "mjpeg"), ("audio", "aac")])
    probed["streams"][0]["disposition"] = {"attached_pic": 1}
    with pytest.raises(screen.Refused) as refused:
        remux.container_for(probed)
    assert refused.value.args[:2] == (415, "unsupported_media_type")


@pytest.mark.parametrize(
    "probed",
    [
        _probe_of(MKV_FAMILY),  # the wrong family
        _probe_of(MOV_FAMILY, "isom"),  # an MP4 brand where MOV was written
        _probe_of(MOV_FAMILY, "qt  ", streams=[("video", "h264"), ("video", "h264")]),
        _probe_of(MOV_FAMILY, "qt  ", streams=[("video", "h264"), ("subtitle", "mov_text")]),
        _probe_of(MOV_FAMILY, "qt  ", streams=[("audio", "aac")]),
        _probe_of(MOV_FAMILY, "qt  ", format_tags={"location": "+51.5074-000.1278/"}),
        _probe_of(MOV_FAMILY, "qt  ", format_tags={"creation_time": "2026-11-01T10:00:00.000000Z"}),
        _probe_of(MOV_FAMILY, "qt  ", format_tags={"encoder": "Lavf61.7.103"}),
        _probe_of(MOV_FAMILY, "qt  ", tags={"handler_name": "Core Media Video"}),
        _probe_of(MOV_FAMILY, "qt  ", tags={"encoder": "Lavc61.19.101 libx264"}),
        _probe_of(MOV_FAMILY, "qt  ", tags={"language": "eng"}),
    ],
)
def test_the_re_sniff_refuses_anything_beyond_codec_facts(probed):
    with pytest.raises(screen.Refused) as refused:
        remux.check(probed, remux.MOV)
    assert refused.value.args[:2] == (415, "unsupported_media_type")


def test_the_re_sniff_passes_what_the_muxer_writes_itself():
    remux.check(
        _probe_of(MOV_FAMILY, "qt  ", format_tags={"minor_version": "512", "compatible_brands": "qt  "}),
        remux.MOV,
    )
    mkv = _probe_of(MKV_FAMILY, format_tags={"encoder": "Lavf"}, tags={"DURATION": "00:00:03.000000000"})
    remux.check(mkv, remux.MATROSKA)
