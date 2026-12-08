from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent / "lancontrol.ico"
SIZE = 512
img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# Rounded dark background
d.rounded_rectangle((16, 16, 496, 496), radius=108, fill=(12, 20, 38, 255))
# Subtle border
d.rounded_rectangle((16, 16, 496, 496), radius=108, outline=(71, 85, 105, 255), width=8)

# Left monitor (host)
d.rounded_rectangle((58, 130, 246, 300), radius=18, fill=(37, 99, 235, 255))
d.rectangle((78, 160, 226, 270), fill=(15, 23, 42, 255))
d.rounded_rectangle((110, 300, 194, 318), radius=4, fill=(37, 99, 235, 255))
d.rounded_rectangle((76, 318, 228, 336), radius=8, fill=(96, 165, 250, 255))
# Little cursor on the left screen
d.polygon([(150, 190), (150, 246), (168, 230), (180, 258), (194, 250), (182, 224), (206, 220)], fill=(255, 255, 255, 255))

# Right monitor (client)
d.rounded_rectangle((266, 130, 454, 300), radius=18, fill=(16, 185, 129, 255))
d.rectangle((286, 160, 434, 270), fill=(15, 23, 42, 255))
d.rounded_rectangle((318, 300, 402, 318), radius=4, fill=(16, 185, 129, 255))
d.rounded_rectangle((284, 318, 436, 336), radius=8, fill=(52, 211, 153, 255))
# Right screen content: a simple "connected" pulse line
points = [(300, 230), (320, 230), (332, 205), (348, 252), (362, 215), (376, 230), (416, 230)]
d.line(points, fill=(110, 231, 183, 255), width=9, joint="curve")

# Link between screens
d.line((246, 220, 266, 220), fill=(226, 232, 240, 255), width=8)
d.ellipse((252, 210, 262, 230), fill=(250, 204, 21, 255))

# Keyboard / mouse hint along bottom
d.rounded_rectangle((106, 380, 406, 444), radius=22, outline=(148, 163, 184, 255), width=8)
for i in range(4):
    x = 140 + i * 52
    d.rounded_rectangle((x, 398, x + 32, 424), radius=6, fill=(148, 163, 184, 255))
d.rounded_rectangle((206, 428, 306, 438), radius=5, fill=(148, 163, 184, 255))

img.save(OUT, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)])
img.resize((256, 256), Image.LANCZOS).save(OUT.with_suffix(".png"))
print("wrote", OUT)
