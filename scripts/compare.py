"""Compare cfnrs with cfn-lint 1.64.0, line by line, on every template under corpus/templates and every
single-rule case under corpus/cases.

Usage: python scripts/compare.py <path to cfnrs> [--json]   (cfn-lint must be on PATH)
Prints matching lines, lines only cfn-lint printed ("missing") and lines only cfnrs printed ("extra"), per rule,
and whether the shared lines come in the same order. Exit code 1 when cfnrs prints any line cfn-lint does not.
With --json it compares `-f json` instead, which also shows each finding's path, end and parent (what editors and
scripts read): every finding cfn-lint and cfnrs do not both print is listed, and any makes the exit code 1.
"""
import collections
import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SKIP = ("README",)


def templates():
    out = []
    for sub in ("templates", "cases"):
        for d, _, files in os.walk(os.path.join(ROOT, "corpus", sub)):
            for f in files:
                if f.endswith((".yaml", ".yml", ".json", ".template")) and not f.startswith(SKIP):
                    out.append(os.path.relpath(os.path.join(d, f), ROOT).replace(os.sep, "/"))
    return sorted(out)


def run(cmd, files):
    env = dict(os.environ, PYTHONHASHSEED="0")
    by_file = collections.defaultdict(list)
    for i in range(0, len(files), 100):
        r = subprocess.run(cmd + ["-f", "parseable", "--"] + files[i:i + 100], cwd=ROOT, capture_output=True, text=True, env=env)
        for line in r.stdout.splitlines():
            line = line.replace("\\", "/")
            by_file[line.split(":", 1)[0]].append(line)
    return by_file


def run_json(cmd, files):
    env = dict(os.environ, PYTHONHASHSEED="0")
    by_file = collections.defaultdict(collections.Counter)
    for i in range(0, len(files), 100):
        r = subprocess.run(cmd + ["-f", "json", "--"] + files[i:i + 100], cwd=ROOT, capture_output=True, text=True, env=env)
        try:
            found = json.loads(r.stdout or "[]")
        except json.JSONDecodeError:
            # a crash or stray text: the batch counts as one difference, shown with what went to stderr
            print(f"not json from {cmd[0]} on {files[i]} .. {files[min(i + 99, len(files) - 1)]}: {r.stderr[-500:]}")
            by_file[files[i]][("not json", cmd[0])] += 1
            continue
        for m in found:
            loc = m["Location"]
            key = (m["Rule"]["Id"], loc["Start"]["LineNumber"], loc["Start"]["ColumnNumber"], loc["End"]["LineNumber"],
                   loc["End"]["ColumnNumber"], m["Level"], m["Message"], json.dumps(loc["Path"]), m["ParentId"] is not None)
            by_file[m["Filename"].replace("\\", "/")][key] += 1
    return by_file


def main_json():
    files = templates()
    want = run_json(["cfn-lint"], files)
    got = run_json([os.path.abspath(sys.argv[1])], files)
    same = differ = 0
    for f in files:
        a, b = want.get(f, collections.Counter()), got.get(f, collections.Counter())
        same += sum((a & b).values())
        for side, only in (("cfn-lint only", a - b), ("cfnrs only", b - a)):
            for k in only.elements():
                differ += 1
                print(f"{side}: {f}:{k[1]}:{k[2]} {k[0]} path {k[7]} {k[6][:80]}" if len(k) > 7 else f"{side}: {f} {k}")
    print(f"{len(files)} templates · json findings that match {same} · differ {differ}")
    return 1 if differ else 0


def main():
    if "--json" in sys.argv:
        return main_json()
    files = templates()
    want = run(["cfn-lint"], files)
    got = run([os.path.abspath(sys.argv[1])], files)
    match = missing = extra = order = 0
    missing_by, extra_by = collections.Counter(), collections.Counter()
    for f in files:
        a, b = want.get(f, []), got.get(f, [])
        ca, cb = collections.Counter(a), collections.Counter(b)
        both = ca & cb
        match += sum(both.values())
        for line in (ca - cb).elements():
            missing += 1
            missing_by[line.split(":")[5]] += 1
        for line in (cb - ca).elements():
            extra += 1
            extra_by[line.split(":")[5]] += 1
            print("extra:", line)
        keep = lambda xs: [x for x in xs if both[x] > 0]
        if keep(a) != keep(b):
            order += 1
            print("order differs:", f)
    print(f"{len(files)} templates · cfn-lint lines {sum(len(v) for v in want.values())} · match {match} · "
          f"missing {missing} {dict(missing_by.most_common(10))} · extra {extra} {dict(extra_by)} · order differs in {order} files")
    return 1 if extra or order else 0


if __name__ == "__main__":
    sys.exit(main())
