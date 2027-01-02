"""Puts the pictures of a run together into six overviews: overview.py <pictures> <output>"""
import sys, pathlib
from PIL import Image, ImageDraw, ImageFont
src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
B = lambda s: ImageFont.truetype("/usr/share/fonts/noto/NotoSans-Bold.ttf", s)
BG, INK, SOFT, EDGE = "#ffffff", "#1d1a1c", "#5d555a", "#b9b2b6"
M, G = 48, 44

def page(name, title, cols, w, items, label=46, heads=None, crop=None):
    """items: (file, label). heads: one label for each column."""
    tiles = []
    for f, text in items:
        im = Image.open(src / (f + ".png")).convert("RGB")
        if crop: im = im.crop((0, 0, im.width, min(im.height, round(im.width * crop))))
        im = im.resize((w, round(im.height * w / im.width)), Image.LANCZOS)
        tiles.append((im, text))
    W = 2 * M + cols * w + (cols - 1) * G
    rows = [tiles[i:i + cols] for i in range(0, len(tiles), cols)]
    lab = label + 26
    top = M + 84 + 30 + ((lab + 8) if heads else 0)
    H = top + sum(max(t[0].height for t in r) + (lab if any(t[1] for t in r) else 0) + G for r in rows) - G + M
    c = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(c)
    def fit(text, size, width):
        while d.textlength(text, font=B(size)) > width: size -= 1
        return B(size)
    d.text((M, M - 14), title, font=fit(title, 72, W - 2 * M), fill=INK)
    if heads:
        for k, h in enumerate(heads): d.text((M + k * (w + G), top - lab - 2), h, font=fit(h, label + 4, w), fill="#8a2f6b" if k else SOFT)
    y = top
    for r in rows:
        labelled = any(t[1] for t in r)
        for k, (im, text) in enumerate(r):
            x = M + k * (w + G)
            if text: d.text((x, y), text, font=fit(text, label, w), fill=INK)
            yy = y + (lab if labelled else 0)
            c.paste(im, (x, yy)); d.rectangle((x - 2, yy - 2, x + w + 1, yy + im.height + 1), outline=EDGE, width=2)
        y += max(t[0].height for t in r) + (lab if labelled else 0) + G
    c.save(out / name, optimize=True); print(out / name, c.size)

N = lambda p, mode="light", size="1280": f"{p}-{size}-{mode}"
page("1-before-after.png", "1  Before and after", 2, 960, [
    (N("plain/sign-in"), ""), (N("css/sign-in"), ""), (N("plain/apps"), ""), (N("css/apps"), ""),
    (N("plain/sign-in", "dark"), ""), (N("css/sign-in", "dark"), ""), (N("plain/apps", "dark"), ""), (N("css/apps", "dark"), "")],
    heads=["No branding", "Settings and CSS"])
page("2-sign-in.png", "2  Sign-in", 2, 960, [
    (N("css/sign-in"), "First page, with the notice"), (N("css/password"), "Password"),
    (N("css/app-sign-in"), "For an app"), (N("css/consent"), "The app asks once"),
    (N("css/password-wrong", "dark"), "Wrong password"), (N("css/error-denied", "dark"), "No access to the app")])
page("3-apps-and-profile.png", "3  Apps and profile", 2, 960, [
    (N("css/apps"), "My apps"), (N("css/apps", "dark"), "My apps, dark"),
    (N("css/profile"), "Profile"), (N("css/access", "dark"), "My access, dark"),
    (N("css/credentials"), "Credentials, with the crab"), (N("quiet/credentials"), "Credentials, crab turned off")])
page("4-admin.png", "4  Admin pages", 2, 960, [
    (N("css/admin-people"), "People"), (N("css/admin-person-new"), "Form: add a person"),
    (N("css/admin-person"), "One person"), (N("css/admin-apps"), "Apps: no icons in this list"),
    (N("css/admin-app", "dark"), "One app, dark"), (N("css/admin-groups", "dark"), "Groups, dark")])
page("5-phone.png", "5  Phone", 3, 560, [
    (N("css/sign-in", "light", "390"), "Sign-in"), (N("css/password", "light", "390"), "Password"), (N("css/app-sign-in", "dark", "390"), "For an app"),
    (N("css/apps", "light", "390"), "My apps"), (N("css/profile", "dark", "390"), "Profile"), (N("css/credentials", "light", "390"), "Credentials"),
    (N("css/admin-people", "light", "390"), "Admin: people"), (N("css/admin-person-new", "dark", "390"), "Admin: form"), (N("css/error-404", "light", "390"), "Error page")], label=42)
page("6-settings-or-css.png", "6  Settings only, or with CSS", 2, 960, [
    (N("settings/sign-in"), ""), (N("css/sign-in"), ""), (N("settings/sign-in", "dark"), ""), (N("css/sign-in", "dark"), ""),
    (N("settings/apps"), ""), (N("css/apps"), ""), (N("settings/admin-person"), ""), (N("css/admin-person"), "")],
    heads=["Settings only", "Settings and override.css"])
