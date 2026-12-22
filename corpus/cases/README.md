# Single-rule cases

cfn-lint 1.61.0 had 330 rules; 191 of them never fire on its own 260 fixture templates. Each file here is a small template
written to make exactly the rule in its name fire, and every one was checked against cfn-lint itself: the answers, now
from cfn-lint 1.64.0 (333 rules), are in `oracle/cases-cfn-lint-1.64.0.json` (a default run, and a run with `--include-checks I --include-experimental`).
A leading `# flags:` comment says when the rule needs those flags. Some values are taken from cfn-lint's unit tests (MIT-0).

## Not here yet

| Rule | Needs |
|---|---|
| E0003, E0100, E0200, E2900 | a command line, not a template: a glob that matches nothing, a deployment file, a parameter file |
| E2530 | `--regions` |
| E1002, I1002 | a template of about 1 MB (the size limits); to be generated at test time, not stored |

## Rules that cannot fire in 1.61.0

Checked on cfn-lint 1.61.0. In 1.64.0, E1101, E2010, E3008, E3040, E8007, I2010, W1019, W1040 and W2030 fire and have
a case or a test; E1052, E1103, E2003, E3011, E8002, W2031 and W3034 still never appear (`LEDGER.md`, no-original-case).

Sixteen rule ids never appear in the output of the released 1.61.0, whatever the input. The finding either comes out
under another id or not at all, so a port must report the id in the right-hand column, not the one on the left.

| Rule | Why it cannot fire | What appears instead |
|---|---|---|
| E1052 | no rule lists it as a child | nothing |
| E1101 | a child rule's error always keeps the child's id | the child id |
| E1103 | `format` is mapped to it, but resource properties use a rule set without `format` | E3002 |
| E2003 | mapped to `pattern`, which the parameter schema does not use | E2001 |
| E2010, I2010 | mapped to `maxProperties`/`minProperties`, absent from the parameter schema | nothing |
| E3008 | `prefixItems` only descends; the error carries the inner keyword | E3002 |
| E3011 | only `propertyNames` is mapped; the length error keeps `maxLength` | E3001 |
| E3040 | its keyword `*` is compared as a literal string with the path | nothing |
| E8002 | nothing emits the `cfncondition` keyword | E3015 or E1028 |
| E8007 | the error is reassigned to its parent | E8001, E8004, E8005, E8006, E1701, E1702 |
| W1019 | Fn::Sub passes the string, so the check returns at once (fixed after 1.61.0) | nothing |
| W1040 | Fn::ToJsonString overwrites the rule id (fixed after 1.61.0) | E1031 |
| W2030, W2031, W3034 | the error is reassigned to W1030 right after it is raised | W1030 |
