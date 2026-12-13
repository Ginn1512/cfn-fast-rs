# CFN-Fast-RS

Package `cfn-fast-rs`, command `cfnrs`.

A CloudFormation template linter in Rust that aims to give the same answers as
[cfn-lint](https://github.com/aws-cloudformation/cfn-lint): same rule ids, same messages, same line and column, for
every rule. Smaller, lighter and much sooner.

**Status: early.** Do not replace cfn-lint with this yet. The block below is generated, not written by hand.

<!-- ledger:start -->
```text
cfn-lint 1.61.0 on 428 templates (260 fixtures + 168 single-rule cases): 1507 findings by default, 2619 with every rule enabled
rules: 330 in cfn-lint · proven 318 · partial 0 · wrong 0 · mutants-only 0 · not-started 0 · no-original-case 12
findings reproduced exactly: 1507/1507 = 100.0% · extra: 0 · missed in implemented rules: 0
every rule switched on (--include-checks I --include-experimental): 2619/2619 exact · extra: 0 · missed in implemented rules: 0
command line: 27/29 flags, 6/6 output formats
```
<!-- ledger:end -->

## Why

cfn-lint is the standard linter for CloudFormation (about 19 million downloads a month on PyPI, December 2026). It is
written in Python. Measured on one 4-vCPU Linux container, cfn-lint 1.61.0 with bytecode precompiled, cfnrs built with
`--release`:

| | cfn-lint 1.61.0 | cfnrs |
|---|---|---|
| installed size | 155 MB | 2.3 MB, one file (resource schemas for 45 regions inside) |
| `--version` | 0.6 s | 2 ms |
| peak memory, one 4.6 KB template | 120 MB | 4.9 MB |
| peak memory, one 98 KB template | 122 MB | 5.4 MB |
| one 4.6 KB template | 1.3 s | 9 ms |
| all 260 fixture templates in one run | 19.8 s | about 0.4 s |

The last two rows are **not** a like-for-like speed claim yet: cfn-lint runs all of its rules, cfnrs runs the few it has.
Size, start-up and memory are comparable today; speed becomes comparable as the ledger fills.

## How correctness is checked

cfn-lint itself is the oracle, and nothing counts until it is identical.

- `corpus/` holds cfn-lint's own 260 fixture templates. `oracle/` holds every finding cfn-lint 1.61.0 reports on them,
  the list of its 330 rules, and its command-line flags.
- `scripts/ledger.py` runs cfnrs on the same files and compares finding by finding: file, rule id, start line and
  column, end line and column, and message must all match.
- The ledger is fail-closed. A rule is `proven` only when every original case is reproduced and nothing extra is
  reported. A rule that never fires on the corpus is `no-original-case`: unproven until a case exists, whatever the code
  says. One extra finding makes the run fail.
- Fixtures are not enough. `scripts/fetch_eco.sh` fetches 315 public templates (AWS's sample repository, pinned), and the
  ledger compares cfnrs with cfn-lint on those too. A rule that is identical on the fixtures but not on real templates
  stays switched off until it is: W3005 matched 116 of 116 fixture cases and still disagreed on 37 real-world ones (its
  cause was cfn-lint's per-template and per-resource `ignore_checks`, now ported).
- 191 of cfn-lint's 330 rules never fire on its own fixtures, so there was nothing to compare them with. `corpus/cases/`
  adds one minimal template per rule (123 so far), each confirmed to fire in cfn-lint. Sixteen rule ids turned out to be
  unreachable in the released 1.61.0; `corpus/cases/README.md` says why and which id appears instead.
- Broken templates are a third check. `scripts/mutate.py` breaks each template in exactly one place (delete a key, swap a
  value for a wrong type, rename a key, ...), 12,000 times, and cfn-lint judges every mutant. `corpus/mut/` keeps the
  smallest mutants for each rule that fired (634 files, 148 rules). This found disagreements the first two checks could
  not: for example cfn-lint drops its whole dependency graph when a resource type contains a single `{`, because it
  builds labels with `str.format`. cfnrs reproduces that. cfn-lint itself exits with a traceback on 79 of the 12,000
  mutants; `corpus/mut-crash/` keeps 40 of them and the ledger fails if cfnrs does not get through all of them.
- Output formats are compared byte for byte with cfn-lint's, exit code included. One caveat: when a SARIF report has
  two or more rules, cfn-lint lists them in the order of a Python `set`, which changes from run to run; cfnrs lists them
  in order of first appearance, so those reports match cfn-lint's only up to that order. `--build-graph` writes the same
  `.dot` file as cfn-lint with pydot (894 of 894 files identical).
- The YAML parser is a Rust port of libyaml, the parser cfn-lint itself uses, so positions and syntax-error messages
  match by construction.

Full table: [LEDGER.md](LEDGER.md). What was learned by taking cfn-lint apart, and the design that follows: [DESIGN.md](DESIGN.md).

## Use

```bash
cargo build --release
target/release/cfnrs template.yaml other.json     # same output and exit code as cfn-lint
target/release/cfnrs -f parseable -i W3005 -- "templates/**/*.yaml"   # all six formats: default, quiet, parseable, pretty, json, junit, sarif
python scripts/ledger.py --write                  # re-run the comparison, regenerate LEDGER.md and the block above
cargo test --release
```

Runs on Linux, macOS and Windows (one static binary; `cargo build --release --target x86_64-pc-windows-gnu` cross-builds the
Windows one, `cargo zigbuild --release --target aarch64-apple-darwin` (or `x86_64-apple-darwin`) the macOS ones). cfn-lint's output itself differs by operating system, and cfnrs follows the system it runs on: the order of
`E0002` lines (cfn-lint runs its rules in the order an unsorted `os.walk` lists them: NTFS name order on Windows, the
filesystem's order on Linux, APFS name-hash order on macOS: worked out from the APFS key layout, not yet checked on a
real Mac), line ends (`\r\n` on Windows) and template names: on Windows `glob` joins with `\`, accepts
`\` in patterns and folds case (`*.yaml` finds `D.YAML`), and a directory reads as "Permission denied" (checked byte for
byte against cfn-lint on a Windows PC). `--cfn-lint-os linux|windows|macos` picks another one; `--python-hash-seed N` (default 0) reproduces cfn-lint under `PYTHONHASHSEED=N` (set order in messages and output order).
`--keep-going` (cfnrs only, off by default): a template whose `Metadata` names a region cfn-lint does not know is
skipped with the same error line instead of stopping the whole run; the exit code then also carries 32.

## Extra checks (`--extra-rules`)

Off by default, so the output stays cfn-lint's. With `--extra-rules`, cfnrs also reports mistakes cfn-lint 1.61.0 lets
through (ideas from trying AWS's cloudformation-validate on the same templates; code and messages are cfnrs's own). They
use the 91xx ids no cfn-lint rule takes, and behave like any rule (`-i W91`, `Metadata` `ignore_checks`, exit code 4):

| Id | Reports |
|---|---|
| W9101 | an ingress rule from `0.0.0.0/0` or `::/0` to SSH, RDP, a database port, or every port |
| W9102 | a `String` parameter named like a password, secret, token or API key without `NoEcho: true` |
| W9103 | an RDS DB instance or cluster with `StorageEncrypted` missing or false (not one that takes its storage from a cluster or snapshot) |
| W9104 | an RDS DB instance with `PubliclyAccessible: true` |
| W9105 | `Effect: Allow` with `NotAction` or `NotResource` in a policy statement |
| W9106 | an unknown key in a rule or an assertion of `Rules`, with a "did you mean" (`AssetDescription` in AWS's own samples) |
| W9107 | a condition defined exactly like an earlier one |

Only literal values are judged; a value behind a function is left alone. On the 315 public templates of the real-world
check they report 20 lines (16 W9101, 4 W9106), all of them real.

## Roadmap

1. Every rule that has an original case: 139 of 330 today. Ported in order of how often they fire.
2. Original cases for the other 191 rules, generated by running cfn-lint on new templates.
3. The transforms (`AWS::LanguageExtensions`, SAM), every command-line flag and every output format.

## Credits

Rule ids, messages and the fixture templates come from cfn-lint (MIT-0). YAML parsing by `libyaml-safer` (MIT). This
project is not affiliated with Amazon Web Services. MIT licence.
