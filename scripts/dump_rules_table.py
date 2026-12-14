"""Dump the rule table (data/rules.tsv) and the rule load order (data/junit-order.txt) of the installed cfn-lint.

Run with the Python of the cfn-lint to match:  python -I scripts/dump_rules_table.py data/rules.tsv data/junit-order.txt
"""
import sys
from cfnlint.config import ConfigMixIn
from cfnlint.runner.cli import Runner
cfg = ConfigMixIn(["--include-experimental", "--include-checks", "I"])
r = Runner(cfg)
rules = r.rules
LONG = ["https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/", "https://github.com/aws-cloudformation/cfn-lint/blob/main/docs/cfn-schema-specification.md#", "https://docs.aws.amazon.com/", "https://github.com/aws-cloudformation/cfn-lint"]
def ab(u):
    for i, p in enumerate(LONG):
        if u.startswith(p):
            return chr(i + 1) + u[len(p):]
    return u
rows = []
for rid, rule in rules.items():
    rows.append((rid, f"{rid}{'*' if getattr(rule, 'experimental', False) else ''}\t{rule.shortdesc}\t{rule.description}\t{ab(rule.source_url)}"))
open(sys.argv[1], "w").write("".join(x + "\n" for _, x in sorted(rows)))
open(sys.argv[2], "w").write(" ".join(rid for rid, _ in rows) + "\n")
