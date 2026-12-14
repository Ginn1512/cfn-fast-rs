"""Compare cfnrs with cfn-lint 1.63.0, line by line, on every template under corpus/templates.

Usage: python scripts/compare.py <path to cfnrs>   (cfn-lint must be on PATH)
Prints matching lines, lines only cfn-lint printed ("missing") and lines only cfnrs printed ("extra"), per rule,
and whether the shared lines come in the same order. Exit code 1 when cfnrs prints any line cfn-lint does not.
"""
import collections
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SKIP = ("README",)


def templates():
    out = []
    for d, _, files in os.walk(os.path.join(ROOT, "corpus", "templates")):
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


def main():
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
