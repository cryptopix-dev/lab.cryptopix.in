import os
import random
from PIL import Image, ImageDraw, ImageFont, ImageFilter, ImageChops

# -------- CONFIG --------
TEMPLATE_PATH = "./empty_card.webp"
FONTS_FOLDER = "./fonts"   # folder containing .ttf or .otf script fonts
NAME_BOX = (3300, 860, 4920, 1620) # (left, top, right, bottom)
OUTPUT_FILE = "sign_card.webp"
# ------------------------

def get_random_font_path():
    fonts = [
        os.path.join(FONTS_FOLDER, f)
        for f in os.listdir(FONTS_FOLDER)
        if f.lower().endswith((".ttf", ".otf"))
    ]
    if not fonts:
        raise ValueError("No fonts (.ttf or .otf) found in ./fonts/")
    return random.choice(fonts)

def simple_signature_image(text, font_path, font_size=160):
    """Render a clean handwritten-style signature with light effects."""
    
    # Basic rendering canvas
    w = font_size * (len(text) + 4)
    h = font_size * 5
    canvas = Image.new("RGBA", (w, h), (255, 255, 255, 0))
    
    draw = ImageDraw.Draw(canvas)
    font = ImageFont.truetype(font_path, font_size)

    # Draw crisp text on mask
    mask = Image.new("L", (w, h), 0)
    mdraw = ImageDraw.Draw(mask)
    mdraw.text((font_size, font_size // 2), text, fill=215, font=font)

    # Slight blur → simulates ink softness
    mask = mask.filter(ImageFilter.GaussianBlur(0.2))

    # Stronger fade on the right side
    FADE_FACTOR = 0.4  # lower → stronger fade
    fade = Image.new("L", (w, h), 0)
    fd = ImageDraw.Draw(fade)
    for x in range(w):
        fade_value = int(255 * (FADE_FACTOR + (1 - FADE_FACTOR) * (1 - x / w)))
        fd.line((x, 0, x, h), fill=fade_value)
    mask = ImageChops.multiply(mask, fade)


    # Apply mask to ink color
    ink = Image.new("RGBA", (w, h), (10, 10, 80, 255))
    ink.putalpha(mask)

    # Rotate lightly
    angle = 10 
    ink = ink.rotate(angle, expand=True, resample=Image.BICUBIC)

    # Trim transparency
    bbox = ink.getbbox()
    if bbox:
        ink = ink.crop(bbox)

    return ink

def paste_signature(template_img, signature_img, box):
    left, top, right, bottom = box
    box_w = right - left
    box_h = bottom - top

    sig_w, sig_h = signature_img.size
    
    # Scale to fit
    scale = min(box_w * 0.9 / sig_w, box_h * 0.9 / sig_h)
    new_size = (int(sig_w * scale), int(sig_h * scale))
    signature_img = signature_img.resize(new_size, resample=Image.LANCZOS)

    sig_w, sig_h = signature_img.size

    # Center in box
    x = left + (box_w - sig_w) // 2
    y = top + (box_h - sig_h) // 2

    template_img.paste(signature_img, (x, y), signature_img)
    return template_img

def write_name_on_card(name):
    template = Image.open(TEMPLATE_PATH).convert("RGBA")
    font_path = get_random_font_path()

    signature = simple_signature_image(
        name,
        font_path=font_path,
        font_size=165
    )

    final = paste_signature(template, signature, NAME_BOX)
    return final

# -------- RUN EXAMPLE --------
if __name__ == "__main__":
    output = write_name_on_card("Siddhuchelluru")
    output.save(OUTPUT_FILE)
    output.show()
    print("Saved:", OUTPUT_FILE)
