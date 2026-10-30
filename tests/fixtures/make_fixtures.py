"""Rebuilds the committed screening fixtures: python tests/fixtures/make_fixtures.py"""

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
