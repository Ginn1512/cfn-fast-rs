"""Draw docs/terminal.svg from two real captures of the same template.

In CloudFormation/MacrosExamples/Explode of aws-cloudformation-templates:
    (time cfn-lint test.yaml) > DIR/demo-a.txt 2>&1
    (time cfnrs test.yaml) > DIR/demo-b.txt 2>&1
    python3 scripts/terminal_svg.py DIR docs/terminal.svg
Only the user/sys lines of `time` and a doubled blank line are left out.
"""
import html
import re
import sys
from pathlib import Path

S = Path(sys.argv[1])
OUT = Path(sys.argv[2])
runs = [("cfn-lint test.yaml", (S / "demo-a.txt").read_text()), ("cfnrs test.yaml", (S / "demo-b.txt").read_text())]

BG, BAR, INK, DIM, PROMPT, OURS, THEIRS = "#0d1117", "#161b22", "#e6edf3", "#8b949e", "#7ee787", "#58a6ff", "#e6edf3"
E, W = "#ff7b72", "#d29922"
LH, X, FS = 19, 20, 13
FONT = "ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,'Liberation Mono',monospace"

rows = []  # (text spans)
for i, (cmd, out) in enumerate(runs):
    if i:
        rows.append([])
    rows.append([(PROMPT, "$ "), (INK, "time "), (INK, cmd)])
    lines = out.rstrip("\n").split("\n")
    lines = [ln for ln in lines if not ln.startswith(("user\t", "sys\t"))]
    while lines and lines[-1] == "":
        lines.pop()
    lines = [ln for k, ln in enumerate(lines) if ln or k == 0 or lines[k - 1]]  # one blank line, not two
    for ln in lines:
        m = re.match(r"^([EWI]\d{4})( .*)$", ln)
        if m:
            rows.append([(E if m[1][0] == "E" else W, m[1]), (INK, m[2])])
        elif ln.startswith("real\t"):
            t = ln.split("\t", 1)[1]
            rows.append([(DIM, "real  "), (OURS if i else THEIRS, t)])
        else:
            rows.append([(DIM, ln)])

w, top = 720, 44
h = top + LH * len(rows) + 18
out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
       f'aria-labelledby="t"><title id="t">cfn-lint and cfnrs print the same three findings for one template; '
       f'cfn-lint takes 0.871 s, cfnrs 0.009 s</title>',
       f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="10" fill="{BG}" stroke="#30363d"/>',
       f'<path d="M0 10a10 10 0 0 1 10-10h{w - 20}a10 10 0 0 1 10 10v20h-{w}z" fill="{BAR}"/>',
       f'<text x="{w / 2}" y="19.5" font-family="{FONT}" font-size="11.5" fill="{DIM}" text-anchor="middle">'
       'same template, same output</text>',
       f'<g font-family="{FONT}" font-size="{FS}" xml:space="preserve">']
for n, spans in enumerate(rows):
    y = top + LH * n + 6
    if spans:
        body = "".join(f'<tspan fill="{c}">{html.escape(t)}</tspan>' for c, t in spans)
        out.append(f'<text x="{X}" y="{y}">{body}</text>')
out.append("</g></svg>")
OUT.write_text("\n".join(out) + "\n", encoding="utf-8")
print(OUT, len(rows), "rows", h, "px")
