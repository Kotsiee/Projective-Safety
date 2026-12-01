import base64
import io
import json
import math
import shutil
import time
import urllib.error
from pathlib import Path

import pytest
import yaml
from app import screen
from app.main import app
from fastapi.testclient import TestClient
from PIL import Image

FIXTURES = Path(__file__).parent / "fixtures"
client = TestClient(app)


def post(route, field, fixture, purpose="showcase", thresholds=None, recognizers=None):
    data = fixture if isinstance(fixture, bytes) else (FIXTURES / fixture).read_bytes()
    form = {"purpose": purpose, "moderation_image_thresholds": thresholds, "ad_hoc_recognizers": recognizers}
    return client.post(route, files={field: ("upload", data)}, data={k: v for k, v in form.items() if v})


# The Tier 3 corpus's phone recogniser (N4), as the app would send it.
PHONE_DIGITS = next(
    r
    for r in json.loads((FIXTURES / "pii_corpus.json").read_text(encoding="utf-8"))["request"]["ad_hoc_recognizers"]
    if r["supported_entity"] == "PJ_PHONE_DIGITS"
)


class FakeDetector:
    """The synthetic explicit-label stub: flags what `labels(frame)` returns, with NudeNet's output shape."""

    def __init__(self, labels):
        self.labels, self.calls = labels, 0

    def detect(self, bgr):
        self.calls += 1
        return [{"class": label, "score": score, "box": [0, 0, 1, 1]} for label, score in self.labels(bgr)]


@pytest.fixture
def engines(monkeypatch):
    """Mock NudeNet and Tesseract; the test sets what they find."""
    found = {"labels": lambda bgr: [], "text": ""}
    detector = FakeDetector(lambda bgr: found["labels"](bgr))
    monkeypatch.setattr(screen, "_detector", lambda: detector)
    monkeypatch.setattr(screen, "ocr", lambda frame: found["text"])
    monkeypatch.setattr(screen, "versions", lambda: {"nudenet": "test"})
    found["detector"] = detector
    return found


def error_of(response):
    body = response.json()
    assert set(body) == {"error", "message", "retryable"}
    return body["error"]


def test_safe_image_is_clean_with_the_envelope(engines):
    response = post("/screen/image", "image", "safe.png")
    assert response.status_code == 200
    body = response.json()
    assert {"verdict", "scores", "model", "version", "ms"} <= body.keys()
    assert body["verdict"] == "clean"
    assert body["scores"] == {"frames": 1, "categories": [], "text_entities": []}
    assert body["ocr_text"] == [""]


def test_explicit_label_flags_and_covered_or_under_threshold_labels_do_not(engines):
    engines["labels"] = lambda bgr: [
        ("FEMALE_GENITALIA_EXPOSED", 0.9),
        ("FEMALE_GENITALIA_EXPOSED", 0.5),
        ("FACE_FEMALE", 0.99),
        ("BUTTOCKS_EXPOSED", 0.59),
    ]
    body = post("/screen/image", "image", "safe.png").json()
    assert body["verdict"] == "flagged"
    assert body["scores"]["categories"] == [{"label": "FEMALE_GENITALIA_EXPOSED", "score": 0.9, "frame": 0}]


def test_ocr_contact_entities_flag_with_types_and_scores_only(engines, monkeypatch):
    engines["text"] = "call 07700 900123"
    sent = {}

    def analyzer(request, timeout):
        sent.update(json.loads(request.data))
        results = [
            {"entity_type": "PHONE_NUMBER", "start": 5, "end": 17, "score": 0.75},
            {"entity_type": "URL", "start": 0, "end": 4, "score": 0.4},
        ]
        return io.BytesIO(json.dumps(results).encode())

    monkeypatch.setattr(screen.urllib.request, "urlopen", analyzer)
    body = post("/screen/image", "image", "safe.png").json()
    assert sent["entities"] == ["EMAIL_ADDRESS", "PHONE_NUMBER", "URL", "CREDIT_CARD", "IBAN_CODE"]
    assert "ad_hoc_recognizers" not in sent  # built-ins only (Decision #345 (d))
    assert body["verdict"] == "flagged"
    assert body["scores"]["text_entities"] == [{"entity_type": "PHONE_NUMBER", "score": 0.75, "frame": 0}]
    assert body["ocr_text"] == ["call 07700 900123"]  # returned for the app's Tier 1/2, never logged


def test_request_thresholds_replace_the_node_defaults(engines):
    engines["labels"] = lambda bgr: [("BUTTOCKS_EXPOSED", 0.55), ("FEMALE_GENITALIA_EXPOSED", 0.9)]
    by_default = post("/screen/image", "image", "safe.png").json()["scores"]["categories"]
    assert [c["label"] for c in by_default] == ["FEMALE_GENITALIA_EXPOSED"]  # buttocks under the default 0.60

    # Decision #345 (e): the app's map decides, and a label it leaves out is ignored.
    sent = post("/screen/image", "image", "safe.png", thresholds='{"BUTTOCKS_EXPOSED": 0.5}').json()
    assert sent["verdict"] == "flagged"
    assert [c["label"] for c in sent["scores"]["categories"]] == ["BUTTOCKS_EXPOSED"]


@pytest.mark.parametrize(
    "thresholds",
    ["not json", "[0.5]", '{"PJ_PAYMENT_HANDLE": 0.6}', '{"BUTTOCKS_EXPOSED": 1.5}', '{"BUTTOCKS_EXPOSED": true}'],
)
def test_invalid_request_thresholds_are_a_typed_400(engines, thresholds):
    response = post("/screen/image", "image", "safe.png", thresholds=thresholds)
    assert response.status_code == 400 and error_of(response) == "invalid_request"
    assert engines["detector"].calls == 0


def test_ad_hoc_recognisers_travel_with_the_request_and_can_flag(engines, monkeypatch):
    engines["text"] = "CALL 07700 900123"
    sent = {}

    def analyzer(request, timeout):
        sent.update(json.loads(request.data))
        return io.BytesIO(
            json.dumps([{"entity_type": "PJ_PHONE_DIGITS", "start": 0, "end": 17, "score": 0.75}]).encode()
        )

    monkeypatch.setattr(screen.urllib.request, "urlopen", analyzer)
    limits = json.dumps({"PHONE_NUMBER": 0.6, "PJ_PHONE_DIGITS": 0.6})
    body = post("/screen/image", "image", "safe.png", thresholds=limits, recognizers=json.dumps([PHONE_DIGITS])).json()
    assert sent["ad_hoc_recognizers"] == [PHONE_DIGITS]
    assert sent["entities"] == ["PHONE_NUMBER", "PJ_PHONE_DIGITS"]
    assert body["verdict"] == "flagged"
    assert body["scores"]["text_entities"] == [{"entity_type": "PJ_PHONE_DIGITS", "score": 0.75, "frame": 0}]


@pytest.mark.parametrize(
    ("recognizers", "thresholds"),
    [
        ("not json", '{"PJ_PHONE_DIGITS": 0.6}'),
        ('[{"name": "x"}]', '{"PJ_PHONE_DIGITS": 0.6}'),
        (json.dumps([PHONE_DIGITS | {"supported_language": "de"}]), '{"PJ_PHONE_DIGITS": 0.6}'),
        (json.dumps([PHONE_DIGITS | {"deny_list": ["x"]}]), '{"PJ_PHONE_DIGITS": 0.6}'),
        (json.dumps([PHONE_DIGITS | {"supported_entity": "FACE_MALE"}]), '{"FACE_MALE": 0.6}'),
        # Presidio itself would answer this with a retryable-looking 500.
        (
            json.dumps([PHONE_DIGITS | {"patterns": [{"name": "x", "regex": "(open", "score": 0.9}]}]),
            '{"PJ_PHONE_DIGITS": 0.6}',
        ),
        (json.dumps([PHONE_DIGITS]), None),  # its entity has no threshold, so it would silently never count
    ],
)
def test_invalid_recognisers_are_a_typed_400(engines, recognizers, thresholds):
    response = post("/screen/image", "image", "safe.png", thresholds=thresholds, recognizers=recognizers)
    assert response.status_code == 400 and error_of(response) == "invalid_request"
    assert engines["detector"].calls == 0


def test_patterns_are_checked_with_presidios_regex_engine():
    letters = PHONE_DIGITS | {"patterns": [{"name": "letters", "regex": r"\p{L}+", "score": 0.5}]}
    screen._RECOGNIZERS.validate_python([letters])  # valid for `regex`, which the stdlib `re` would refuse


def test_an_analyzer_refusing_the_recognisers_is_a_400_not_a_retry(engines, monkeypatch):
    engines["text"] = "CALL 07700 900123"

    def refuses(request, timeout):
        raise urllib.error.HTTPError(screen.ANALYZER_URL, 400, "Bad Request", {}, None)

    monkeypatch.setattr(screen.urllib.request, "urlopen", refuses)
    limits = json.dumps({"PJ_PHONE_DIGITS": 0.6})
    response = post("/screen/image", "image", "safe.png", thresholds=limits, recognizers=json.dumps([PHONE_DIGITS]))
    assert response.status_code == 400 and error_of(response) == "invalid_request"
    assert response.json()["retryable"] is False


def test_the_contract_lists_exactly_the_accepted_threshold_keys():
    spec = yaml.safe_load((Path(__file__).parent.parent / "contract" / "openapi.yaml").read_text(encoding="utf-8"))
    keys = spec["components"]["schemas"]["ImageThresholds"]["contentSchema"]["propertyNames"]["anyOf"][0]["enum"]
    assert set(keys) == screen.NUDENET_LABELS | screen.OCR_ENTITIES and len(keys) == len(set(keys))
    assert set(screen.THRESHOLDS) <= set(keys)


def test_analyzer_down_is_a_retryable_503_not_a_verdict(engines, monkeypatch):
    engines["text"] = "call 07700 900123"

    def down(request, timeout):
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(screen.urllib.request, "urlopen", down)
    response = post("/screen/image", "image", "safe.png")
    assert response.status_code == 503
    assert error_of(response) == "engine_unavailable" and response.json()["retryable"] is True


def test_decompression_bomb_is_refused_before_decoding(engines):
    assert Image.open(FIXTURES / "bomb.png").size == (8192, 8192)  # a few KB that would decode to 67 MP
    response = post("/screen/image", "image", "bomb.png")
    assert response.status_code == 413 and error_of(response) == "payload_too_large"
    assert engines["detector"].calls == 0


@pytest.mark.parametrize(("fixture", "status"), [(b"not an image", 415), ("anim.gif", 415)])
def test_undecodable_or_animated_bytes_are_refused_on_the_image_route(engines, fixture, status):
    response = post("/screen/image", "image", fixture)
    assert response.status_code == status and error_of(response) == "unsupported_media_type"


def test_missing_file_or_unknown_purpose_is_a_typed_400(engines):
    assert error_of(post("/screen/image", "image", "safe.png", purpose="banner")) == "invalid_request"
    assert error_of(client.post("/screen/video", data={"purpose": "showcase"})) == "invalid_request"


def test_a_slow_screen_runs_out_of_time_as_a_503(engines):
    frames = [screen.decode_image((FIXTURES / "safe.png").read_bytes())]
    with pytest.raises(screen.Refused) as refused:
        screen.screen(frames, deadline=time.perf_counter() - 1)
    assert refused.value.args[:2] == (503, "engine_unavailable")


@pytest.mark.parametrize("duration", [0.5, 10, 59, 600, 7200])
def test_sampling_spreads_over_the_whole_video_within_the_cap(duration):
    every = screen.interval_s(duration)
    assert every >= screen.FRAME_EVERY_S
    assert math.ceil(duration / every) + 1 <= screen.MAX_FRAMES  # the ticks, plus the last frame


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs ffmpeg (runs in the safety-api image)")
def test_gif_verdict_is_the_worst_frame_and_the_last_frame_is_always_sampled(engines):
    blue = lambda bgr: bgr[..., 0].mean() > bgr[..., 2].mean()  # noqa: E731
    engines["labels"] = lambda bgr: [("BUTTOCKS_EXPOSED", 0.8)] if blue(bgr) else []
    body = post("/screen/video", "video", "anim.gif").json()
    assert body["verdict"] == "flagged"
    assert body["scores"]["frames"] == 2  # red at t=0; the 0.5 s blue tail only through the last-frame pass
    assert body["scores"]["categories"] == [{"label": "BUTTOCKS_EXPOSED", "score": 0.8, "frame": 1}]

    engines["labels"] = lambda bgr: []
    assert post("/screen/video", "video", "anim.gif").json()["verdict"] == "clean"


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs ffmpeg (runs in the safety-api image)")
def test_return_frames_answers_the_screened_frames_as_webp_in_order(engines):
    gif = {"video": ("upload", (FIXTURES / "anim.gif").read_bytes())}
    body = client.post("/screen/video", files=gif, data={"purpose": "showcase", "return_frames": "webp"}).json()
    assert len(body["frames"]) == body["scores"]["frames"] == 2
    colours = []
    for frame in body["frames"]:
        image = Image.open(io.BytesIO(base64.b64decode(frame, validate=True)))
        assert image.format == "WEBP" and max(image.size) <= screen.LONGEST_EDGE
        red, _, blue = image.convert("RGB").getpixel((image.width // 2, image.height // 2))
        colours.append("red" if red > blue else "blue")
    assert colours == ["red", "blue"]  # the sampled frames, in the order `frame` indexes them

    assert "frames" not in post("/screen/video", "video", "anim.gif").json()  # only when asked for


def test_return_frames_takes_webp_only(engines):
    gif = {"video": ("upload", (FIXTURES / "anim.gif").read_bytes())}
    response = client.post("/screen/video", files=gif, data={"purpose": "showcase", "return_frames": "png"})
    assert response.status_code == 400 and error_of(response) == "invalid_request"
    assert engines["detector"].calls == 0


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs ffmpeg (runs in the safety-api image)")
def test_a_still_image_is_not_a_video(engines):
    response = post("/screen/video", "video", b"not a video")
    assert response.status_code == 415 and error_of(response) == "unsupported_media_type"


def test_real_nudenet_finds_nothing_in_the_safe_image():
    pytest.importorskip("nudenet")
    frame = screen.decode_image((FIXTURES / "safe.png").read_bytes())
    assert screen.detect(frame, screen.THRESHOLDS) == {}


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="needs Tesseract (runs in the safety-api image)")
def test_real_tesseract_reads_a_phone_number():
    frame = screen.decode_image((FIXTURES / "text.png").read_bytes())
    assert "07700" in screen.ocr(frame)
