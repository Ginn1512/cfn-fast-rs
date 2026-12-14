"""List the cfn-lint rules built on CfnLintKeyword and FormatKeyword (what nhanh 32 ports in bulk).

Run it with the python of the installed cfn-lint (an isolated user, clean env), for example:
    su an isolated user -s /bin/bash -c 'cd snip32 && env -i PATH=/usr/bin:/bin HOME=$HOME \
        python dump_keyword_rules.py' > keyword-rules.tsv
One line per rule: id, kind, class, keywords (comma), own `validate`/`format` method (yes/no), source lines, source file,
and the SHAPE of the own `validate` (what src/rules_keyword.rs groups the second batch by): string, mapping, parameters,
resources, descend, regions, own; `data` when there is no own method.
Rules without their own method are pure data (a schema or a table) and fit the common runner.

    python3 scripts/dump_keyword_rules.py gate MUT_DIR SO_MUT.py   (plain python3, no cfn-lint import)
measures every rule of `rules_keyword::UNPROVEN` on the five yardsticks of scripts/gate_rules.py (imported, its own
gate file is not touched) and writes data/keyword-rules-gate.tsv: `on` only for 0 extra everywhere; the others stay
silent (`off` with their counts).

    python3 scripts/dump_keyword_rules.py iam POLICIES_JSON   (plain python3: reads the installed data file only)
writes data/iam-policies.bin, the IAM service table of W3037 / I3510 (`cfnlint/data/AdditionalSpecs/Policies.json`,
MIT-0): u32 length of the text, then the text as raw LZMA1. One line per entry, in the order of the file:
`S<TAB>service`, `A<TAB>action[<TAB>resource<US>resource...]` (no third field when the action has no list or string
of `Resources`), `R<TAB>resource<TAB>arn format<US>...`. 2.1 MB of JSON become ~0.1 MB; decoded on first use."""
import inspect
import re
import sys
from pathlib import Path

SHAPES = (("context.regions", "regions"), ("context.resources", "resources"), ("context.parameters", "parameters"),
          ("descend(", "descend"), ("isinstance(instance, dict)", "mapping"), ('"string")', "string"), ("isinstance(instance, str)", "string"))


def shape(cls) -> str:
    try:
        body = inspect.getsource(vars(cls)["validate"])
    except (KeyError, OSError, TypeError):
        return "-"
    return next((name for needle, name in SHAPES if needle in body), "own")


def gate(mut_dir: str, so_mut: str) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import gate_rules as g

    path = g.HERE / "data" / "keyword-rules-gate.tsv"
    block = re.search(r"pub const UNPROVEN: &\[&str\] = &\[([^\]]*)\]", (g.HERE / "src" / "rules_keyword.rs").read_text()).group(1)
    ids = re.findall(r'"(\w+)"', block)

    def write(rows):
        head = "# id\ton|off\treason (written by scripts/dump_keyword_rules.py gate: on = 0 extra on every yardstick)"
        path.write_text("\n".join([head] + [f"{r}\t{s}\t{w}".rstrip("\t") for r, s, w in rows]) + "\n", encoding="utf-8")

    write([(r, "on", "") for r in ids])
    g.build()
    extra, _, _ = g.measure(set(ids), mut_dir, so_mut)
    rows = []
    for rid in ids:
        counts = {k: v[rid] for k, v in extra.items() if v[rid]}
        rows.append((rid, "off" if counts else "on", " ".join(f"{k}={v}" for k, v in counts.items())))
    write(rows)
    g.build()
    after, summary, so_line = g.measure(set(ids), mut_dir, so_mut)
    print("\n".join(summary))
    print(so_line)
    for r in rows:
        print(*r)
    left = {k: dict(v) for k, v in after.items() if sum(v.values())}
    print(f"on {sum(s == 'on' for _, s, _ in rows)} / {len(rows)} - extra after the gate (these rules): {left or 0}")
    return 0


def iam(policies: str) -> int:
    import json
    import lzma

    lines = []
    for service, v in json.load(open(policies, encoding="utf-8")).items():
        lines.append(f"S\t{service}")
        for action, a in v.get("Actions", {}).items():
            r = a.get("Resources")
            r = [r] if isinstance(r, str) else r
            lines.append(f"A\t{action}" + ("\t" + "\x1f".join(r) if isinstance(r, list) else ""))
        for name, res in v.get("Resources", {}).items():
            lines.append(f"R\t{name}\t" + "\x1f".join(res.get("ARNFormats") or []))
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    assert not any(c in x for x in lines for c in "\n")
    filters = [{"id": lzma.FILTER_LZMA1, "preset": 9 | lzma.PRESET_EXTREME, "lc": 3, "lp": 0, "pb": 0}]
    out = Path(__file__).resolve().parent.parent / "data" / "iam-policies.bin"
    out.write_bytes(len(raw).to_bytes(4, "little") + lzma.compress(raw, format=lzma.FORMAT_RAW, filters=filters))
    print(f"{out}: {len(raw)} -> {out.stat().st_size} bytes, {len(lines)} lines")
    return 0


def main() -> int:
    from cfnlint.core import get_rules
    from cfnlint.rules import CloudFormationLintRule
    from cfnlint.rules.formats.FormatKeyword import FormatKeyword
    from cfnlint.rules.jsonschema.CfnLintKeyword import CfnLintKeyword

    rules = get_rules([], [], ["I", "W", "E"], include_experimental=True)
    seen, rows = set(), []
    stack = list(rules.rules.values()) if hasattr(rules.rules, "values") else list(rules)
    while stack:
        r = stack.pop()
        if id(r) in seen:
            continue
        seen.add(id(r))
        stack.extend(getattr(r, "child_rules", {}).values())
        kind = "keyword" if isinstance(r, CfnLintKeyword) else "format" if isinstance(r, FormatKeyword) else None
        if not kind or not getattr(r, "id", None):
            continue
        cls = type(r)
        own = "format" if kind == "format" else "validate"
        base = (CfnLintKeyword, FormatKeyword, CloudFormationLintRule, object)
        own_method = any(own in vars(c) for c in cls.__mro__ if c not in base)
        # rules are loaded from files by path: `inspect` cannot find the class, its methods know their file
        code = next((f.__code__ for f in vars(cls).values() if inspect.isfunction(f)), None)
        src = code.co_filename if code else ""
        lines = len(open(src).read().splitlines()) if src else 0
        kw = r.keywords if kind == "keyword" else [r.format_keyword or ""]
        rows.append((r.id, kind, cls.__name__, ",".join(kw or []), "yes" if own_method else "no", str(lines), src.split("site-packages/")[-1],
                     shape(cls) if own_method else "data"))
    for row in sorted(rows):
        print("\t".join(row))
    return 0


if __name__ == "__main__":
    sys.exit(gate(*sys.argv[2:4]) if sys.argv[1:2] == ["gate"] else iam(sys.argv[2]) if sys.argv[1:2] == ["iam"] else main())
