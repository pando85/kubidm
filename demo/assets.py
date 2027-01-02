"""Draws the logo, the favicon and the app icons of the invented company Quillmoor Works."""
import sys, pathlib
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
out = pathlib.Path(sys.argv[1])
F = "/usr/share/fonts/noto/NotoSerifDisplay-%s.ttf"
S = "/usr/share/fonts/noto/NotoSans-SemiBold.ttf"
import os
if not os.path.exists(S): S = "/usr/share/fonts/noto/NotoSans-Bold.ttf"

def words(text, font, size, x, y, track=0):
    f = TTFont(font); gs = f.getGlyphSet(); cmap = f.getBestCmap(); k = size / f["head"].unitsPerEm
    d = []
    for c in text:
        g = cmap[ord(c)]; p = SVGPathPen(gs, ntos=lambda v: f"{v:.2f}".rstrip("0").rstrip("."))
        gs[g].draw(TransformPen(p, (k, 0, 0, -k, x, y))); d.append(p.getCommands())
        x += gs[g].width * k + track
    return "".join(d), x

def mark(quill, hill, sun=None):
    """A quill that stands in the moor. 64 x 64."""
    return (
        # the feather, with a cut for the shaft and two notches
        f'<path fill="{quill}" d="M53 3C35 5 22 14 18 27c-2 6-2 11-1 16l3 1c1-7 4-14 9-20-3 7-5 13-6 21 5 0 9-1 13-4l-3-3 7-1c3-3 5-7 6-11l-4-1 6-3c3-6 4-12 5-19z"/>'
        # the moor: two slopes
        f'<path fill="{hill}" d="M3 50c9-5 17-4 25 0s20 6 33-3v6c-12 8-24 7-34 3-9-4-16-4-24-1z"/>'
        f'<path fill="{hill}" d="M9 59c7-2 12-1 18 1 8 2 16 2 25-1-9 6-19 7-28 4-5-2-9-3-15-4z"/>'
    )
def svg(w, h, body, title=None):
    t = f"<title>{title}</title>" if title else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">{t}{body}</svg>\n'

for name, quill, hill, text, small in [("logo.svg", "#b04f12", "#4a1f3d", "#35152b", "#7a5a70"), ("logo-dark.svg", "#f2a65e", "#e9c9de", "#fff6ee", "#e0c3d6")]:
    a, x1 = words("Quillmoor", F % "Bold", 49, 88, 50, 0.3)
    w = round(x1 + 12)
    (out/"branding"/name).write_text(svg(w, 68, f'<g transform="translate(10 2)">{mark(quill, hill)}</g><path fill="{text}" d="{a}"/>', "Quillmoor Works"))
(out/"branding"/"favicon.svg").write_text(svg(64, 64, '<rect width="64" height="64" rx="14" fill="#4a1f3d"/><g transform="translate(7.5 6) scale(.78)">' + mark("#f2a65e", "#f3dcea") + "</g>", "Quillmoor Works"))

# The apps: one family. A tile in one of five colours, and a simple white drawing with one accent.
P, O, G, B, C = "#4a1f3d", "#a9480f", "#4d5a26", "#38446b", "#8a5a0c"
def icon(bg, body): return svg(96, 96, f'<rect width="96" height="96" fill="{bg}"/>{body}')
L = 'fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"'
A = "#ffc58a"
icons = {
 "letterbox": icon(P, f'<path {L} d="M20 32h56v36H20z"/><path {L} d="m21 34 27 20 27-20"/><circle cx="74" cy="30" r="9" fill="{A}" stroke="{P}" stroke-width="4"/>'),
 "shift_rota": icon(B, f'<path {L} d="M21 28h54v46H21zM21 42h54M35 20v12M61 20v12"/><path fill="{A}" d="M31 50h14v14H31z"/><path {L} d="M55 57h9"/>'),
 "mill_handbook": icon(G, f'<path {L} d="M48 30c-7-6-17-8-28-7v44c11-1 21 1 28 7 7-6 17-8 28-7V23c-11-1-21 1-28 7zM48 30v44"/><path stroke="{A}" stroke-width="5" stroke-linecap="round" d="M58 41l8-2M58 53l8-2"/>'),
 "stockroom": icon(O, f'<path {L} d="M20 22v54M76 22v54M20 46h56M20 72h56"/><path fill="#fff" d="M29 29h14v13H29z"/><path fill="{A}" d="M52 54h16v14H52z"/><path fill="#fff" d="M30 58h14v10H30z"/>'),
 "press_floor": icon(B, f'<circle cx="48" cy="31" r="12" {L}/><circle cx="48" cy="65" r="12" {L}/><path stroke="{A}" stroke-width="5" stroke-linecap="round" d="M16 48h64"/><circle cx="48" cy="31" r="3" fill="#fff"/><circle cx="48" cy="65" r="3" fill="#fff"/>'),
 "ink_recipes": icon(C, f'<path {L} d="M48 18c11 15 19 24 19 36a19 19 0 0 1-38 0c0-12 8-21 19-36z"/><path fill="{A}" d="M34 56h28a14 14 0 0 1-28 0z"/>'),
 "order_ledger": icon(G, f'<path {L} d="M26 20h44v56H26z"/><path {L} d="M37 34h22M37 46h22"/><path stroke="{A}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" fill="none" d="m38 61 6 6 13-12"/>'),
 "payslips": icon(O, f'<path {L} d="M24 18h48v58l-8-6-8 6-8-6-8 6-8-6-8 6z"/><circle cx="48" cy="38" r="8" fill="{A}"/><path {L} d="M37 56h22"/>'),
}
for n, s in icons.items(): (out/"apps"/f"{n}.svg").write_text(s)
