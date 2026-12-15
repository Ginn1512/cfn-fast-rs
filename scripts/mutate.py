#!/usr/bin/env python3
"""Mutation corpus: break templates in exactly one place and let cfn-lint judge every mutant.

    python scripts/mutate.py make <count> <seed> <out-dir> <template-dir>...   # writes <out-dir>/lo/NNNNNN.json
    python scripts/mutate.py judge <out-dir>                                   # oracle-parseable.txt, oracle-files.txt, oracle-crash.txt
    python scripts/mutate.py make2 <count> <seed> <out-dir> <template-dir>     # same mutants on every OS (bases sorted by posix
                                                                               # path); writes mutants.sha256 to check that

Run it with the Python that has cfn-lint installed, as an unprivileged user without network: it executes cfn-lint on
thousands of deliberately broken inputs. `judge` runs cfn-lint on batches of 40 files; cfn-lint sometimes dies with a
traceback and then the whole batch has no answer, so a failed batch is judged again one file at a time and the files
that crash on their own go to oracle-crash.txt (no answer means no oracle).
"""
import concurrent.futures as cf
import copy
import glob
import json
import os
import random
import subprocess
import sys

CFN = os.path.join(os.path.dirname(sys.executable), "cfn-lint")
VALUES = [None, True, 0, -1, 99999999999, "", "x", "arn:aws:iam::123456789012:role/x", "10.0.0.0/33", "ami-123", "sg-12345", "vpc-zzz",
          "us-east-1a", "2010-09-10", [], {}, ["a"], {"Ref": "Missing"}, {"Fn::GetAtt": ["Missing", "Arn"]}, {"Fn::Sub": "${Missing}"},
          {"Fn::Join": ["", "x"]}, {"Fn::If": ["Missing", "a", "b"]}, {"Fn::FindInMap": ["M", "a"]}, {"Fn::Select": [9, ["a"]]},
          {"Fn::ImportValue": {"Fn::GetAtt": ["A", "B"]}}, {"Fn::Base64": ["a"]}, {"Fn::GetAZs": 1}, {"Fn::Split": ["a"]},
          {"Fn::Cidr": ["10.0.0.0/8", 999, 40]}, {"Fn::Length": "x"}, {"Fn::ToJsonString": 1}, {"Ref": "AWS::NoValue"}, {"Ref": "AWS::Region"},
          "{{resolve:ssm:x}}", "{{resolve:secretsmanager:a:SecretString:b}}", "${AWS::Region}", "a" * 300]
NEW_KEYS = ["DependsOn", "Condition", "DeletionPolicy", "UpdateReplacePolicy", "Metadata", "CreationPolicy", "UpdatePolicy", "Properties", "Type",
            "Other", "Default", "AllowedValues", "AllowedPattern", "MinLength", "MaxLength", "MinValue", "MaxValue", "NoEcho", "Description",
            "Export", "Value"]


def paths(o, p=()):
    yield p
    if isinstance(o, dict):
        for k, v in o.items():
            yield from paths(v, p + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from paths(v, p + (i,))


def at(o, p):
    for k in p:
        o = o[k]
    return o


def mutate(t, rnd):
    t = copy.deepcopy(t)
    p = rnd.choice([p for p in paths(t) if p])
    parent, key = at(t, p[:-1]), p[-1]
    op = rnd.choice(["delete", "replace", "replace", "replace", "add", "rename", "repeat"])
    if op == "delete":
        del parent[key]
    elif op == "add" and isinstance(at(t, p), dict):
        at(t, p)[rnd.choice(NEW_KEYS)] = copy.deepcopy(rnd.choice(VALUES))
    elif op == "rename" and isinstance(parent, dict):
        parent[str(key) + rnd.choice(["x", " ", "-", "1"])] = parent.pop(key)
    elif op == "repeat" and isinstance(parent, list):
        parent.extend(copy.deepcopy(parent) * rnd.choice([1, 30]))
    else:
        parent[key] = copy.deepcopy(rnd.choice(VALUES))
    return t


def make(count, seed, out, dirs):
    from cfnlint.decode import decode

    rnd = random.Random(seed)
    os.makedirs(out + "/lo", exist_ok=True)
    base = []
    for d in dirs:
        for f in sorted(glob.glob(d + "/**/*", recursive=True)):
            if f.endswith((".yaml", ".yml", ".json")) and os.path.getsize(f) < 40000:
                try:
                    t, errors = decode(f)
                except Exception:  # noqa: BLE001 - a template cfn-lint cannot read is not a base
                    continue
                if t and not errors and isinstance(t.get("Resources"), dict):
                    base.append(json.loads(json.dumps(t, default=str)))
    for i in range(count):
        with open(f"{out}/lo/{i:06d}.json", "w", encoding="utf-8") as fh:
            json.dump(mutate(rnd.choice(base), rnd), fh)
    print(f"{len(base)} base templates, {count} mutants")


def make2(count, seed, out, d):
    """`make` that gives byte-identical mutants on Linux and Windows: the bases are ordered by their posix path under
    <template-dir> (glob order differs between the two), and one sha256 over all mutants proves the copies are equal."""
    import hashlib
    import pathlib

    from cfnlint.decode import decode

    rnd = random.Random(seed)
    os.makedirs(out + "/lo", exist_ok=True)
    root = pathlib.Path(d)
    names = sorted((p.relative_to(root).as_posix(), p) for p in root.rglob("*") if p.is_file())
    base = []
    for _, f in names:
        if f.suffix in (".yaml", ".yml", ".json") and f.stat().st_size < 40000:
            try:
                t, errors = decode(str(f))
            except Exception:  # noqa: BLE001, S112 - a template cfn-lint cannot read is not a base
                continue
            if isinstance(t, dict) and not errors and isinstance(t.get("Resources"), dict):
                base.append(json.loads(json.dumps(t, default=str)))
    h = hashlib.sha256()
    for i in range(count):
        text = json.dumps(mutate(rnd.choice(base), rnd))
        h.update(text.encode("utf-8"))
        with open(f"{out}/lo/{i:06d}.json", "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    with open(out + "/mutants.sha256", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(h.hexdigest() + "\n")
    print(f"{len(base)} base templates, {count} mutants, sha256 {h.hexdigest()}")


def judge(out):
    files = sorted(glob.glob(out + "/lo/*.json"))

    def run(batch):
        r = subprocess.run([CFN, "-f", "parseable", "-t", *batch], capture_output=True, text=True, check=False)
        return r.stdout, (r.returncode < 0 or r.returncode > 14 or "Traceback" in r.stderr)

    def one(batch):
        text, crashed = run(batch)
        if not crashed:
            return text, batch, []
        texts, ok, bad = [], [], []
        for f in batch:
            o, c = run([f])
            (bad if c else ok).append(f)
            if not c:
                texts.append(o)
        return "".join(texts), ok, bad

    answered, crashed = [], []
    with cf.ThreadPoolExecutor(4) as ex, open(out + "/oracle-parseable.txt", "w", encoding="utf-8") as fh:
        for text, ok, bad in ex.map(one, [files[i:i + 40] for i in range(0, len(files), 40)]):
            fh.write(text)
            answered += ok
            crashed += bad
    for name, rows in (("oracle-files.txt", answered), ("oracle-crash.txt", crashed)):
        with open(f"{out}/{name}", "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
    print(f"{len(answered)} answered, {len(crashed)} crash cfn-lint")


if __name__ == "__main__":
    if len(sys.argv) >= 6 and sys.argv[1] == "make":
        make(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5:])
    elif len(sys.argv) == 6 and sys.argv[1] == "make2":
        make2(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5])
    elif len(sys.argv) == 3 and sys.argv[1] == "judge":
        judge(sys.argv[2])
    else:
        sys.exit(__doc__)
