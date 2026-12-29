"""Compare cfnrs with cfn-lint on public templates nobody wrote for cfnrs, one file per run.

    python3 scripts/outside.py [--set serverless|others|all] [--work DIR] target/release/cfnrs

Clones each repository below at the commit it was measured on (into --work, default /tmp/cfnrs-outside), takes every
file that looks like a CloudFormation template, runs cfn-lint (from PATH) and cfnrs on each file ON ITS OWN in that
file's directory set as the repository root, and compares the parseable lines and the exit codes. One file per run
matters: cfn-lint and cfnrs both stop the whole run on some templates, and a batch of files would then hide every other
file's lines. PYTHONHASHSEED=0 for cfn-lint, as everywhere in this repository.

Prints a JSON summary, then one line per difference ("missing", "extra", "cfnrs crashed", "cfn-lint crashed",
"exit differs"). Exit 1 when cfnrs prints a line cfn-lint does not, or crashes.
"""
import argparse, collections, concurrent.futures as cf, json, os, re, subprocess, sys

SERVERLESS = [("aws-samples/serverless-patterns", "d6b7ed3a")]
OTHERS = [
    ("aws-cloudformation/aws-cloudformation-macros", "e5cb01b3d33b948993688fc739b6ab813f238a63"),
    ("aws-ia/cfn-ps-microsoft-activedirectory", "ea935033c326e45193cd562aabcd964cd6c9d2ce"),
    ("aws-quickstart/quickstart-aws-vpc", "e7ab8614e05bcaf0b87aadbafa8c1916274a07c7"),
    ("aws-quickstart/quickstart-linux-bastion", "b0284b7e4580e415ede5a280f591adbb414f3373"),
    ("aws-samples/amazon-sagemaker-secure-mlops", "c299dd7495bcd7ffb1929abd7a761446a39c2be2"),
    ("aws-samples/aws-refarch-wordpress", "ad192b9605b988643e8cb381fc7293da05d0ffad"),
    ("aws-samples/aws-security-reference-architecture-examples", "9706b763f10db26eb34d5d238a607a9bc5227658"),
    ("aws-samples/ecs-refarch-cloudformation", "a257e226b33bd9d2a721e5afd9d7e8b66dbacfdc"),
    ("aws-solutions/aws-control-tower-customizations", "3cdb03140dd46a10b95bdf7c7ada838e86bfa2b2"),
    ("awslabs/aws-config-rules", "4ba27e80ed96fc5e94acc298bf2ad888c340826e"),
    ("widdix/aws-cf-templates", "ff835c920eb32d0d2026eb2abbd6be3986f17f15"),
]


def fetch(work, repo, commit):
    d = os.path.join(work, repo.replace("/", "_"))
    if not os.path.isdir(d):
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", f"https://github.com/{repo}", d], check=True)
    subprocess.run(["git", "-C", d, "checkout", "-q", commit], check=True)
    return d


def templates(root, serverless):
    out = []
    for d, _, fs in os.walk(root):
        if "/.git" in d + "/":
            continue
        for f in fs:
            p = os.path.join(d, f)
            if serverless:
                if f in ("template.yaml", "template.yml"):
                    out.append(p)
                continue
            if not f.endswith((".yaml", ".yml", ".template", ".json")):
                continue
            try:
                text = open(p, encoding="utf-8", errors="replace").read(200000)
            except OSError:
                continue
            if re.search(r'(^|\n)\s*"?Resources"?\s*:', text) and ("AWSTemplateFormatVersion" in text or re.search(r'Type"?\s*:\s*"?AWS::', text)):
                out.append(p)
    return sorted(out)


def run(cmd, root, f):
    env = dict(os.environ, PYTHONHASHSEED="0")
    r = subprocess.run(cmd + ["-f", "parseable", "--", os.path.relpath(f, root)], cwd=root, capture_output=True, text=True, env=env, timeout=900)
    return r.returncode, r.stdout.splitlines(), r.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cfnrs")
    ap.add_argument("--set", default="all", choices=["serverless", "others", "all"])
    ap.add_argument("--work", default="/tmp/cfnrs-outside")
    a = ap.parse_args()
    cfnrs = os.path.abspath(a.cfnrs)
    os.makedirs(a.work, exist_ok=True)
    sets = {"serverless": [(SERVERLESS, True)], "others": [(OTHERS, False)], "all": [(SERVERLESS, True), (OTHERS, False)]}[a.set]
    jobs = []
    for repos, serverless in sets:
        for repo, commit in repos:
            root = fetch(a.work, repo, commit)
            jobs += [(root, f) for f in templates(root, serverless)]

    def one(job):
        root, f = job
        return root, f, run(["cfn-lint"], root, f), run([cfnrs], root, f)

    total = collections.Counter()
    notes = []
    with cf.ThreadPoolExecutor(os.cpu_count() or 4) as ex:
        for root, f, (ra, la, ea), (rb, lb, eb) in ex.map(one, jobs):
            name = os.path.relpath(f, a.work)
            total["files"] += 1
            if ra == 1 and "Traceback" in ea and not la:
                # cfn-lint dies on it: cfnrs must print nothing and exit 1 too
                total["cfn_lint_dies"] += 1
            if rb < 0 or rb >= 100:
                total["cfnrs_crashed"] += 1
                notes.append(f"cfnrs crashed | {name}")
            ca, cb = collections.Counter(la), collections.Counter(lb)
            total["lines_cfn_lint"] += len(la)
            total["same"] += sum((ca & cb).values())
            for l, n in (ca - cb).items():
                total["missing"] += n
                notes.append(f"missing | {l}")
            for l, n in (cb - ca).items():
                total["extra"] += n
                notes.append(f"extra | {l}")
            if ra != rb:
                total["exit_differs"] += 1
                notes.append(f"exit differs | {name}: cfn-lint {ra}, cfnrs {rb}")
    print(json.dumps(dict(total), indent=1))
    for n in notes:
        print(n[:300])
    sys.exit(1 if total["extra"] or total["cfnrs_crashed"] else 0)


main()
