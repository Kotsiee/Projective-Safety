"""Rebuilds the committed screening fixtures: python tests/fixtures/make_fixtures.py

phone.mp4 needs ffmpeg with libx264, so rebuild it inside the safety-api image (README §Develop).
"""

import shutil
import subprocess
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).parent

# A plain gradient: nothing for NudeNet or OCR to find.
safe = Image.linear_gradient("L").resize((128, 128)).convert("RGB")
safe.save(HERE / "safe.png")

# Red for 1 s, then blue for 0.5 s: at one frame per 2 s only the "last frame always" rule samples the blue.
frames = [Image.new("RGB", (64, 64), color) for color in ("red", "blue")]
frames[0].save(HERE / "anim.gif", save_all=True, append_images=frames[1:], duration=[1000, 500], loop=0)

# 8192 x 8192 (67 MP) in a few KB: over the 16 MP limit, under Pillow's own bomb check.
Image.new("1", (8192, 8192)).save(HERE / "bomb.png", optimize=True)

# A phone number for the real Tesseract test.
text = Image.new("RGB", (900, 140), "white")
ImageDraw.Draw(text).text((30, 40), "CALL 07700 900123", fill="black", font=ImageFont.load_default(size=56))
text.save(HERE / "text.png")

# A phone-like MP4 for the remux (N3), carrying everything the remux must drop: GPS, creation time, make and model
# (as plain keys and Apple's mdta keys), a device handler name and creation time on the video stream, a second video
# stream, a subtitle with text the OCR never sees, and a timecode (tmcd) data stream per video stream.
if shutil.which("ffmpeg") is None:
    print("ffmpeg not found: phone.mp4 left as it is")
else:
    with tempfile.TemporaryDirectory() as work:
        subtitles = Path(work) / "subs.srt"
        subtitles.write_text("1\n00:00:00,000 --> 00:00:02,000\nCALL 07700 900123\n", encoding="utf-8")
        taken = "2026-11-01T10:00:00.000000Z"
        tags = {
            "location": "+51.5074-000.1278/",
            "com.apple.quicktime.location.ISO6709": "+51.5074-000.1278+011.000/",
            "creation_time": taken,
            "make": "Apple",
            "model": "iPhone 15 Pro",
            "com.apple.quicktime.make": "Apple",
            "com.apple.quicktime.model": "iPhone 15 Pro",
            "com.apple.quicktime.software": "17.1",
        }
        subprocess.run(
            ["ffmpeg", "-nostdin", "-v", "error", "-y"]
            + ["-f", "lavfi", "-i", "testsrc=size=320x240:rate=15:duration=3"]
            + ["-f", "lavfi", "-i", "testsrc2=size=160x120:rate=15:duration=3"]
            + ["-f", "lavfi", "-i", "sine=frequency=440:sample_rate=22050:duration=3"]
            + ["-i", str(subtitles), "-map", "0:v", "-map", "1:v", "-map", "2:a", "-map", "3:s"]
            + ["-c:v", "libx264", "-preset", "veryfast", "-crf", "32", "-pix_fmt", "yuv420p", "-g", "30"]
            + ["-threads", "1", "-c:a", "aac", "-b:a", "24k", "-c:s", "mov_text", "-timecode", "00:00:00:00"]
            + [arg for key, value in tags.items() for arg in ("-metadata", f"{key}={value}")]
            + ["-metadata:s:v:0", "handler_name=Core Media Video", "-metadata:s:v:0", f"creation_time={taken}"]
            + ["-metadata:s:a:0", "handler_name=Core Media Audio"]
            + ["-movflags", "use_metadata_tags", str(HERE / "phone.mp4")],
            check=True,
        )
