"""Write the logo files in design/logo/ from the one pixel grid in src/logo.py."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent / "src"))
import logo

OUT = pathlib.Path(__file__).resolve().parents[1] / "logo"
LIGHT = {"var(--tx)": "#0F172A", "var(--brand)": "#16A34A"}
DARK = {"var(--tx)": "#E9ECF1", "var(--brand)": "#3FC46F"}
REDUCED = "@media(prefers-reduced-motion:reduce){*{animation:none!important}.scan,.cur{display:none}}"


def write(name, svg, colors, css=""):
    for var, value in colors.items():
        svg = svg.replace(var, value)
    svg = svg.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ', 1)
    if css:
        head, rest = svg.split(">", 1)
        svg = f"{head}><style>{css}{REDUCED}</style>{rest}"
    (OUT / name).write_text(svg + "\n", encoding="utf-8", newline="\n")


for suffix, colors in (("", LIGHT), ("-dark", DARK)):
    write(f"mark{suffix}.svg", logo.mark(16, label="AutoPwn"), colors)
    write(f"lockup{suffix}.svg", logo.lockup(8), colors)
    write(f"animated{suffix}.svg", logo.animated(8), colors, logo.CSS)
    write(f"loader{suffix}.svg", logo.loader(4), colors, logo.CSS)
