#!/usr/bin/env python3
"""Draw the README benchmark chart (docs/bench-light.svg, docs/bench-dark.svg).

The numbers are the ones in the README table, measured with scripts/bench.py on one
4-vCPU Linux machine. Change them here and rerun: python3 scripts/bench_chart.py
"""
from pathlib import Path

PANELS = [  # title, what the ratio means, cfn-lint value, cfnrs value, how to print a value
    ("Lint the 316 AWS sample template files", "faster", 26.4, 0.25, lambda v: f"{v:g} s"),
    ("Peak memory, one 28 KB template", "less memory", 128, 14.1, lambda v: f"{v:g} MB"),
    ("Installed size", "smaller", 157, 4.2, lambda v: f"{v:g} MB"),
]

THEMES = {
    "light": dict(ink="#191919", ink2="#666666", axis="#c2c2c2", ours="#257de0", theirs="#a8a8a8"),
    "dark": dict(ink="#efefef", ink2="#9c9c9c", axis="#474747", ours="#338ced", theirs="#5e5e5e"),
}

W, LEFT, RIGHT = 760, 132, 92          # label column and room for the value after the longest bar
BAR, GAP, PANEL_H, TOP = 18, 8, 92, 44
FONT = "system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"


def bar(x, y, w, h, fill, r=4):
    """Bar square at the baseline, 4px rounded at the data end."""
    w = max(w, r + 1)
    return (f'<path d="M{x},{y}h{w - r}a{r},{r} 0 0 1 {r},{r}v{h - 2 * r}a{r},{r} 0 0 1 -{r},{r}'
            f'h-{w - r}z" fill="{fill}"/>')


def svg(theme):
    c = THEMES[theme]
    h = TOP + PANEL_H * len(PANELS) + 22
    plot = W - LEFT - RIGHT
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" viewBox="0 0 {W} {h}" '
           f'font-family="{FONT}" role="img" aria-labelledby="t">',
           '<title id="t">cfnrs against cfn-lint 1.64.0: 26.4 s vs 0.25 s on 316 template files, '
           '128 MB vs 14.1 MB peak memory, 157 MB vs 4.2 MB installed. Lower is better.</title>',
           f'<text x="0" y="18" font-size="16" font-weight="600" fill="{c["ink"]}">cfnrs vs cfn-lint 1.64.0</text>',
           f'<text x="0" y="36" font-size="12.5" fill="{c["ink2"]}">Same output, line for line. '
           'Lower is better. Same 4-vCPU Linux machine, median of several runs.</text>']
    for i, (title, word, theirs, ours, fmt) in enumerate(PANELS):
        y0 = TOP + i * PANEL_H + 14
        out.append(f'<text x="0" y="{y0 + 4}" font-size="12.5" font-weight="600" fill="{c["ink2"]}">{title}</text>')
        y = y0 + 14
        for name, v, fill, bold in (("cfnrs", ours, c["ours"], True), ("cfn-lint", theirs, c["theirs"], False)):
            w = plot * v / theirs
            weight = ' font-weight="600"' if bold else ""
            out.append(f'<text x="{LEFT - 10}" y="{y + 13}" font-size="13"{weight} text-anchor="end" '
                       f'fill="{c["ink"]}">{name}</text>')
            out.append(bar(LEFT, y, w, BAR, fill))
            ratio = f'  ·  {theirs / ours:.0f}× {word}' if bold else ""
            out.append(f'<text x="{LEFT + max(w, 5) + 8}" y="{y + 13}" font-size="13"{weight} '
                       f'fill="{c["ink"]}">{fmt(v)}<tspan fill="{c["ink2"]}" font-weight="400">{ratio}</tspan></text>')
            y += BAR + GAP
        out.append(f'<line x1="{LEFT}" y1="{y0 + 10}" x2="{LEFT}" y2="{y - GAP + 4}" stroke="{c["axis"]}"/>')
    out.append(f'<text x="0" y="{h - 4}" font-size="11.5" fill="{c["ink2"]}">'
               'Reproduce: python3 scripts/bench.py -- &lt;command&gt;</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    docs = Path(__file__).resolve().parent.parent / "docs"
    docs.mkdir(exist_ok=True)
    for t in THEMES:
        (docs / f"bench-{t}.svg").write_text(svg(t), encoding="utf-8")
        print(docs / f"bench-{t}.svg")
