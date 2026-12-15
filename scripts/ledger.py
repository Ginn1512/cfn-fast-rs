"""Obligation ledger: everything cfn-lint does that cfnrs must reproduce, and what is proven so far.

    python scripts/ledger.py [--bin target/release/cfnrs] [--show 10] [--write]

cfn-lint is the oracle. `oracle/cfn-lint-<version>.json` holds every finding it reports on its own fixture templates
(vendored in `corpus/`). A finding of cfnrs counts only when file, rule id, start line/column, end line/column and
message are all identical. The ledger is fail-closed: a rule is `proven` only when cfnrs reproduces every original
case and reports nothing extra. A rule that never fires on the corpus is `no-original-case`: unproven, whatever the code says.

Exit code 1 when cfnrs reports a finding cfn-lint does not (status `wrong`). `--write` regenerates LEDGER.md.
"""
import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
# Two rules compare Lambda runtimes with today's date (W2531, E2533). The oracle files were produced on this day, so the
# comparison pins it; without the pin the ledger would drift as runtimes reach their end of life.
os.environ.setdefault("CFNRS_TODAY", "2026-12-07")
CLI_DONE = {"--custom-rules", "--configure-rule", "--build-graph", "--override-spec", "--registry-schemas", "--help", "--template", "--ignore-bad-template", "--ignore-templates", "--format", "--list-rules", "--regions", "--ignore-checks", "--include-checks", "--mandatory-checks", "--version", "--output-file", "--non-zero-exit-code", "--list-templates", "--debug", "--info", "--config-file", "--merge-configs", "--include-experimental", "--parameters", "--parameter-files", "--deployment-files"}  # flags that do what cfn-lint does, proven by tests/cli*; a flag that is only accepted (--update-specs) does not count
# cfn-lint exit codes: 2 errors, 4 warnings, 8 informational (or-ed), 32 for a bad region or configuration. A panic is 101 or a signal.
EXIT_OK = {*range(15), 32}
FORMATS_DONE = {"quiet", "parseable", "pretty", "json", "junit", "sarif"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=str(HERE / "target" / "release" / "cfnrs"))
    ap.add_argument("--show", type=int, default=8)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    oracle = json.loads(next((HERE / "oracle").glob("cfn-lint-*.json")).read_text(encoding="utf-8"))
    # one minimal template per rule that the fixtures never trigger (corpus/cases), judged by cfn-lint like the rest
    cases_file = next((HERE / "oracle").glob("cases-*.json"), None)
    cases = json.loads(cases_file.read_text(encoding="utf-8")) if cases_file else {"files": [], "runs": {"default": {"findings": []}, "all": {"findings": []}}}
    rules = json.loads((HERE / "oracle" / "rules.json").read_text(encoding="utf-8"))["rules"]
    cli = json.loads((HERE / "oracle" / "cli.json").read_text(encoding="utf-8"))
    kinds = {r["id"]: (r["bases"] or ["?"])[0] for r in json.loads((HERE / "oracle" / "rule-map.json").read_text(encoding="utf-8"))}
    done = set(subprocess.run([a.bin, "--implemented"], capture_output=True, text=True, check=True).stdout.split())
    t0 = time.perf_counter()
    r = subprocess.run([a.bin, "-f", "parseable", *oracle["files"]], capture_output=True, text=True, cwd=HERE / "corpus", check=False)
    ms = (time.perf_counter() - t0) * 1000
    ours = collections.Counter()
    more = subprocess.run([a.bin, "-f", "parseable", *cases["files"]], capture_output=True, text=True, cwd=HERE / "corpus", check=False).stdout if cases["files"] else ""
    # cases that need command-line flags or side files (parameter/deployment files, regions, a bad glob): each runs in its
    # own directory with its own arguments, exactly as cfn-lint was run for the oracle; file names get the case's prefix
    flagged = cases.get("flagged", [])

    def made(fc: dict, where: Path) -> None:
        # a template too big to keep in the repository (E1002/I1002 size limits): a head, then one character repeated
        for m in fc.get("make", []):
            (where / m["file"]).write_text(m["head"] + m["pad"] * (m["size"] - len(m["head"]) - 1) + "\n", encoding="utf-8")

    def run_flagged(extra: list[str]) -> str:
        text = ""
        for fc in flagged:
            with tempfile.TemporaryDirectory() as tmp:
                where = Path(tmp) / "case"
                shutil.copytree(HERE / "corpus" / fc["dir"], where)
                made(fc, where)
                o = subprocess.run([a.bin, "-f", "parseable", *extra, *fc["args"]], capture_output=True, text=True, cwd=where, check=False).stdout
            text += "".join(f"flag/{fc['id']}/{line}\n" for line in o.splitlines() if line.count(":") >= 6)
        return text

    more += run_flagged([])
    for line in (r.stdout + more).splitlines():
        f, l1, c1, l2, c2, rule, msg = line.split(":", 6)
        ours[(f, rule, int(l1), int(c1), int(l2), int(c2), msg)] += 1
    flat = lambda rows: collections.Counter((*x[:6], x[6].replace("\n", " ")) for x in rows)
    default = flat(oracle["runs"]["default"]["findings"] + cases["runs"]["default"]["findings"] + [x for fc in flagged for x in fc["default"]])
    everything = flat(oracle["runs"]["all"]["findings"] + cases["runs"]["all"]["findings"] + [x for fc in flagged for x in fc["all"]])
    mut_file = next((HERE / "oracle").glob("mut-*.json"), None)
    mut = json.loads(mut_file.read_text(encoding="utf-8")) if mut_file else None
    fires_in_mut = collections.Counter(x[1] for x in mut["runs"]["default"]["findings"]) if mut else {}
    same, extra, missed = ours & default, ours - default, default - ours
    # second pass with every rule switched on (informational and experimental rules only fire here)
    ra = subprocess.run([a.bin, "-f", "parseable", *oracle["runs"]["all"]["flags"], *oracle["files"], *cases["files"]], capture_output=True, text=True, cwd=HERE / "corpus", check=False)
    ours_all = collections.Counter()
    for line in (ra.stdout + run_flagged(oracle["runs"]["all"]["flags"])).splitlines():
        f, l1, c1, l2, c2, rule, msg = line.split(":", 6)
        ours_all[(f, rule, int(l1), int(c1), int(l2), int(c2), msg)] += 1
    want_all = collections.Counter({k: v for k, v in everything.items() if k[1] in done})
    a_same, a_extra, a_missed = ours_all & want_all, ours_all - want_all, want_all - ours_all
    rows, tally = [], collections.Counter()
    for rule in rules:
        rid = rule["id"]
        n_def = sum(v for k, v in default.items() if k[1] == rid)
        n_every = sum(v for k, v in everything.items() if k[1] == rid)
        n_all = n_every + fires_in_mut.get(rid, 0)  # a mutant that triggers the rule is a case too
        ok = sum(v for k, v in same.items() if k[1] == rid)
        ok_every = sum(v for k, v in a_same.items() if k[1] == rid)
        bad = sum(v for k, v in extra.items() if k[1] == rid) + sum(v for k, v in a_extra.items() if k[1] == rid)
        # proven = every original case reproduced in both passes; a rule whose only cases are mutants is judged by the mutation check below
        status = ("wrong" if bad else "no-original-case" if not n_all else "not-started" if rid not in done
                  else "mutants-only" if not n_every else "proven" if ok == n_def and ok_every == n_every else "partial")
        tally[status] += 1
        rows.append((rid, status, ok, n_def, n_all, bad, rule["short"], kinds.get(rid, "?"), ok_every, n_every))
    total = sum(default.values())
    summary = [
        (f"{oracle['tool']} on {len(oracle['files']) + len(cases['files'])} templates ({len(oracle['files'])} fixtures + {len(cases['files'])} single-rule cases): "
         f"{total} findings by default, {sum(everything.values())} with every rule enabled"),
        f"rules: {len(rules)} in cfn-lint · " + " · ".join(f"{k} {tally[k]}" for k in ("proven", "partial", "wrong", "mutants-only", "not-started", "no-original-case")),
        (f"findings reproduced exactly: {sum(same.values())}/{total} = {sum(same.values()) / total:.1%} · extra: {sum(extra.values())} · missed in implemented rules: "
         f"{sum(v for k, v in missed.items() if k[1] in done)}"),
        (f"every rule switched on ({' '.join(oracle['runs']['all']['flags'])}): {sum(a_same.values())}/{sum(everything.values())} exact · "
         f"extra: {sum(a_extra.values())} · missed in implemented rules: {sum(a_missed.values())}"),
        f"command line: {len(CLI_DONE)}/{len(cli['flags'])} flags, {len(FORMATS_DONE)}/{len(cli['formats'])} output formats",
    ]
    print("\n".join(summary))
    print(f"cfnrs time for all {len(oracle['files'])} templates in one run: {ms:.0f} ms (cfn-lint: {oracle['runs']['default']['seconds']} s)")
    for name, s in (("extra", extra), ("missed", collections.Counter({k: v for k, v in missed.items() if k[1] in done})), ("all extra", a_extra), ("all missed", a_missed - missed)):
        for k in sorted(s)[: a.show]:
            print(f"  {name}: {k[0]}:{k[2]}:{k[3]}:{k[4]}:{k[5]}:{k[1]}:{k[6][:90]}")
    eco_extra = 0
    eco_file = next((HERE / "oracle").glob("eco-*.json"), None)
    if eco_file and (HERE / "corpus-eco").is_dir():  # real-world templates: fetched by scripts/fetch_eco.sh, not vendored
        eco = json.loads(eco_file.read_text(encoding="utf-8"))
        r = subprocess.run([a.bin, "-f", "parseable", *eco["files"]], capture_output=True, text=True, cwd=HERE / "corpus-eco", check=False)
        mine = collections.Counter()
        for line in r.stdout.splitlines():
            f, l1, c1, l2, c2, rule, msg = line.split(":", 6)
            mine[(f, rule, int(l1), int(c1), int(l2), int(c2), msg)] += 1
        theirs = flat(eco["runs"]["default"]["findings"])
        want = collections.Counter({k: v for k, v in theirs.items() if k[1] in done})
        e_same, e_extra, e_missed = mine & want, mine - want, want - mine
        eco_extra = sum(e_extra.values())
        print(f"real-world check ({len(eco['files'])} public templates): {sum(e_same.values())}/{sum(want.values())} exact in implemented rules · "
              f"extra: {eco_extra} · missed: {sum(e_missed.values())} · cfn-lint reports {sum(theirs.values())} there in all")
        for name, s2 in (("eco extra", e_extra), ("eco missed", e_missed)):
            for k in sorted(s2)[: a.show]:
                print(f"  {name}: {k[0]}:{k[2]}:{k[3]}:{k[4]}:{k[5]}:{k[1]}:{k[6][:90]}")
    mut_extra = 0
    if mut:  # one-edit broken templates (scripts/mutate.py): the cases neither fixtures nor real templates contain
        r = subprocess.run([a.bin, "-f", "parseable", *mut["files"]], capture_output=True, text=True, cwd=HERE / "corpus", check=False)
        mine = collections.Counter()
        for line in r.stdout.splitlines():
            f, l1, c1, l2, c2, rule, msg = line.split(":", 6)
            mine[(f, rule, int(l1), int(c1), int(l2), int(c2), msg)] += 1
        theirs = flat(mut["runs"]["default"]["findings"])
        want = collections.Counter({k: v for k, v in theirs.items() if k[1] in done})
        m_same, m_extra, m_missed = mine & want, mine - want, want - mine
        # templates on which cfn-lint itself dies with a traceback: cfnrs must get through them
        died = subprocess.run([a.bin, "-f", "parseable", *mut["crash_files"]], capture_output=True, cwd=HERE / "corpus", check=False).returncode not in EXIT_OK
        mut_extra = sum(m_extra.values()) + (r.returncode not in EXIT_OK) + died
        print(f"mutation check ({len(mut['files'])} one-edit broken templates): {sum(m_same.values())}/{sum(want.values())} exact in implemented rules · "
              f"extra: {sum(m_extra.values())} · missed: {sum(m_missed.values())} · {len(mut['crash_files'])} more crash cfn-lint, cfnrs: {'CRASH' if died else 'no crash'}")
        for name, s2 in (("mut extra", m_extra), ("mut missed", m_missed)):
            for k in sorted(s2)[: a.show]:
                print(f"  {name}: {k[0]}:{k[2]}:{k[3]}:{k[4]}:{k[5]}:{k[1]}:{k[6][:90]}")
    # the same command must print the same findings every time (a cache keyed by address once made one line come and go)
    unstable = 0
    for cwd, files in ((HERE / "corpus", [*oracle["files"], *cases["files"]]), (HERE / "corpus-eco", eco["files"] if eco_file and (HERE / "corpus-eco").is_dir() else [])):
        if files:
            seen = {subprocess.run([a.bin, "-f", "parseable", *files], capture_output=True, text=True, cwd=cwd, check=False).stdout for _ in range(6)}
            unstable += len(seen) - 1
    print(f"repeat check (6 identical runs of each corpus): {'same output every time' if not unstable else 'OUTPUT DIFFERS BETWEEN RUNS'}")
    if a.write:
        out = ["# Obligation ledger", "", "Generated by `scripts/ledger.py --write`. Do not edit by hand.", "",
               f"Oracle: {oracle['tool']} on {len(oracle['files'])} fixture templates ({oracle['corpus']}) and {len(cases['files'])} single-rule cases (corpus/cases).", "",
               "| Status | Rules | Meaning |", "|---|---|---|",
               f"| proven | {tally['proven']} | every original case reproduced exactly (default pass and every-rule pass), nothing extra |",
               f"| partial | {tally['partial']} | some original cases missed, nothing extra |",
               f"| wrong | {tally['wrong']} | cfnrs reports something cfn-lint does not |",
               f"| mutants-only | {tally['mutants-only']} | ported; fires only on one-edit broken templates, judged by the mutation check |",
               f"| not-started | {tally['not-started']} | original cases exist, rule not ported (or needs a flag cfnrs lacks) |",
               f"| no-original-case | {tally['no-original-case']} | never fires on the corpus: cannot be proven until a case exists |", "",
               f"Findings reproduced exactly: {sum(same.values())} of {total} ({sum(same.values()) / total:.1%}). Extra findings: {sum(extra.values())}.", "",
               f"Command line: {len(CLI_DONE)} of {len(cli['flags'])} flags, {len(FORMATS_DONE)} of {len(cli['formats'])} output formats.", "",
               "By kind of rule in cfn-lint's source (a schema-driven rule is data plus the shared engine):", "",
               "| Kind | Rules | Proven |", "|---|---|---|"]
        by_kind = collections.Counter(r[7] for r in rows)
        out += [f"| {k} | {n} | {sum(1 for r in rows if r[7] == k and r[1] == 'proven')} |" for k, n in by_kind.most_common()]
        out += ["", "| Rule | Kind | Status | Exact | Cases (default) | Exact (all rules on) | Cases (all rules on) | Cases incl. mutants | What it checks |", "|---|---|---|---|---|---|---|---|---|"]
        out += [f"| {rid} | {kind} | {st} | {ok} | {nd} | {oe} | {ne} | {na} | {short} |" for rid, st, ok, nd, na, _, short, kind, oe, ne in rows]
        (HERE / "LEDGER.md").write_text("\n".join(out) + "\n", encoding="utf-8")
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        head, rest = readme.split("<!-- ledger:start -->", 1)
        block = "\n```text\n" + "\n".join(summary) + "\n```\n"
        (HERE / "README.md").write_text(head + "<!-- ledger:start -->" + block + "<!-- ledger:end -->" + rest.split("<!-- ledger:end -->", 1)[1], encoding="utf-8")
    return 1 if extra or a_extra or eco_extra or mut_extra or unstable else 0


if __name__ == "__main__":
    sys.exit(main())
