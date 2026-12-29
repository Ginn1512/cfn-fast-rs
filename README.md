# <img src="docs/logo.svg" width="40" height="40" alt="" align="top"> CFN-Fast-RS

[![ci](https://github.com/Ginn1512/cfn-fast-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Ginn1512/cfn-fast-rs/actions/workflows/ci.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

**Checks AWS CloudFormation and SAM templates for mistakes before you deploy them. A drop-in replacement for
[cfn-lint](https://github.com/aws-cloudformation/cfn-lint), written in Rust.**
Same rule ids, same messages, same line and column, same order, same exit code, in a fraction of the time. On cfn-lint's
own fixtures and 316 AWS sample files the output is the same byte for byte; on other people's templates it can miss a
line now and then ([Known differences](#known-differences)).

Package `cfn-fast-rs`, command `cfnrs`. Matches cfn-lint **1.64.0**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/bench-dark.svg">
  <img alt="cfnrs against cfn-lint 1.64.0: 0.25 s vs 26.4 s on the 316 files of the AWS sample templates repository, 14.1 MB vs 128 MB peak memory, 4.2 MB vs 157 MB installed" src="docs/bench-light.svg" width="760">
</picture>

| | cfn-lint 1.64.0 | cfnrs | |
|---|---|---|---|
| install | 157 MB (a fresh virtualenv with `pip install cfn-lint==1.64.0`) | **4.2 MB**, one file, no runtime | 37× smaller |
| start-up (`--version`) | 527 ms · 71 MB | **2 ms** · 11.9 MB | ~260× |
| one 5 KB template (`EC2/EC2_Instance_With_Ephemeral_Drives.json`) | 778 ms · 123 MB | **8 ms** · 11.9 MB | ~97× |
| one 28 KB template (`Solutions/WebApp/webapp.yaml`) | 1.67 s · 128 MB | **43 ms** · 14.1 MB | ~39× |
| one 1 MB template (`scripts/big_template.py`, 3,368 resources) | 71.9 s · 198 MB | **1.52 s** · 39 MB | ~47× |
| all 316 `.json`/`.yaml`/`.yml` files of [aws-cloudformation-templates](https://github.com/aws-cloudformation/aws-cloudformation-templates) at `a0f43bc`, in one run | 26.4 s · 164 MB | **0.25 s** · 33 MB | ~106× |

Same 4-vCPU Linux machine, median of several runs, cfn-lint with bytecode precompiled. The two named templates are
files of aws-cloudformation-templates. On the 316 real files both print the same 421 findings in the same order (1,266
lines of default output, byte for byte). Reproduce with `python3 scripts/bench.py -- <command>`.
cfnrs here is built with `cargo build --release`. The static Linux download (`cfnrs-x86_64-unknown-linux-musl`), measured
the same way: 0.21 s · 38 MB on the 316 files, 1.48 s · 63 MB on the 1 MB template.
On a Windows 11 desktop (Core i3-12100F, 8 threads), the released `.exe` reads 3,148 public templates (37.1 MB) in one
run in 4.19 s; cfn-lint takes 380.4 s (about 91×). cfnrs uses every core, cfn-lint one process.

### Side by side

| | cfn-lint 1.64.0 | cfnrs |
|---|---|---|
| rules | 333 | the same 333, same output (1515 of 1515 findings, 0 extra), plus 7 optional checks (`--extra-rules`) |
| output formats | 6 | the same 6 |
| configuration | `.cfnlintrc`, `Metadata: cfn-lint`, `-x` | the same |
| command-line options | 33 (4 of them not in `--help`) | 30: all but the maintainer commands `--update-specs`, `--update-iam-policies`, `--update-documentation` (the data of 1.64.0 is built in) |
| custom rules file (`-z`) | yes | yes |
| rules written in Python (`-a DIR`) | yes | no: cfnrs says so on stderr and runs the rest (a module name instead of a directory stops it, see Known differences) |
| cores used for many templates | 1 | all (`CFNRS_JOBS` to limit) |
| fix suggestions | "Did you mean" for properties | also for resource types, `Ref`, `GetAtt`, allowed values (`--hints`) |
| findings on the pull request | through SARIF and code scanning | also straight from the GitHub Action, no SARIF needed |
| VS Code (official AWS extension) | yes | yes, set `cfnLint.path` to `cfnrs` |
| pre-commit, GitHub Action | yes | yes |
| install | `pip`, Homebrew, Docker; needs Python | one file with no runtime; `cargo install` |
| use as a Python library | yes | no |

<img alt="cfn-lint and cfnrs print the same three findings for the Explode macro example; cfn-lint takes 0.871 s, cfnrs 0.009 s" src="docs/terminal.svg" width="720">

The `Explode` macro example of aws-cloudformation-templates, run once with each tool on the same machine.

## Install

Prebuilt binaries for Linux (x86_64, aarch64; static), macOS (Apple silicon, Intel) and Windows are attached to each
[release](https://github.com/Ginn1512/cfn-fast-rs/releases), with `SHA256SUMS`. One file, nothing else to install: no
Python, and no network when it runs, since the resource data of cfn-lint 1.64.0 is inside:

macOS and Linux, or Git Bash on Windows (picks the file for your machine):

```bash
case "$(uname -sm)" in
  "Darwin arm64")  t=aarch64-apple-darwin ;;
  "Darwin x86_64") t=x86_64-apple-darwin ;;
  "Linux aarch64") t=aarch64-unknown-linux-musl ;;
  MINGW*|MSYS*)    t=x86_64-pc-windows-msvc.exe ;;
  *)               t=x86_64-unknown-linux-musl ;;
esac
u=https://github.com/Ginn1512/cfn-fast-rs/releases/latest/download
curl -fsSLo cfnrs "$u/cfnrs-$t" && chmod +x cfnrs && ./cfnrs --version
```

Windows (PowerShell):

```powershell
$u = "https://github.com/Ginn1512/cfn-fast-rs/releases/latest/download"
Invoke-WebRequest "$u/cfnrs-x86_64-pc-windows-msvc.exe" -OutFile cfnrs.exe
.\cfnrs.exe --version
(Get-FileHash .\cfnrs.exe).Hash   # the same as in SHA256SUMS, upper or lower case does not matter
```

On a Mac, use the `curl` block above: macOS blocks a file downloaded with a browser ("Apple could not verify"), because
these are not signed by Apple. Already downloaded it? Check it against `SHA256SUMS`, then
`chmod +x cfnrs-aarch64-apple-darwin && xattr -d com.apple.quarantine cfnrs-aarch64-apple-darwin`.

Move the file to a folder on your `PATH` to type just `cfnrs`, as below; until then it is `./cfnrs` (macOS, Linux) or
`.\cfnrs.exe` (Windows).

Or build it (Rust 1.88 or newer):

```bash
cargo install --git https://github.com/Ginn1512/cfn-fast-rs --tag v0.2.4 --locked
```

## Use

Exactly as cfn-lint: same flags, same configuration files (`.cfnlintrc`, `Metadata: cfn-lint`), same output formats.

```bash
cfnrs template.yaml
cfnrs -f parseable -i W3005 -- "templates/**/*.yaml"
cfnrs -f sarif --output-file results.sarif "templates/**/*.yaml"   # default, quiet, parseable, pretty, json, junit, sarif
```

Exit code: 0 when nothing is found, else 2 for errors, 4 for warnings and 8 for informational findings, added together, as
in cfn-lint. `--non-zero-exit-code error` fails a pipeline on errors only.

**GitHub Actions**

```yaml
- uses: Ginn1512/cfn-fast-rs@v0.2.4
  with:
    args: "templates/**/*.yaml"
```

**VS Code**: the official [CloudFormation Linter extension](https://marketplace.visualstudio.com/items?itemName=kddejong.vscode-cfn-lint)
runs whatever `cfnLint.path` names with `--format json`, which cfnrs prints exactly as cfn-lint does. Set it to `cfnrs`
(for `--hints` there, point it at a small script that runs `cfnrs --hints "$@"`, on Windows a `.cmd` file with
`@cfnrs --hints %*`):

```json
"cfnLint.path": "cfnrs"
```

**pre-commit**: in `.pre-commit-config.yaml` (add the `- repo:` entry under your `repos:` if you already have one).
The first run builds cfnrs from source, about a minute; later runs start at once.

```yaml
repos:
  - repo: https://github.com/Ginn1512/cfn-fast-rs
    rev: v0.2.4
    hooks:
      - id: cfnrs
```

## How compatibility is proven

Every number below comes from running cfn-lint 1.64.0 and cfnrs on the same files and comparing every line. Of cfn-lint's
333 rules, 325 are checked against its real output on templates written for them; the other 8 are rules cfn-lint never
prints under their own id, or that only the broken templates below bring up. The block is printed by `scripts/ledger.py`
(its "flags" counts the options proven by a test, not the ones accepted).

<!-- ledger:start -->
```text
cfn-lint 1.64.0 on 435 templates (260 fixtures + 175 single-rule cases): 1515 findings by default, 2641 with every rule enabled
rules: 333 in cfn-lint · proven 325 · partial 0 · wrong 0 · mutants-only 1 · not-started 0 · no-original-case 7
findings reproduced exactly: 1515/1515 = 100.0% · extra: 0 · missed in implemented rules: 0
every rule switched on (--include-checks I --include-experimental): 2641/2641 exact · extra: 0 · missed in implemented rules: 0
command line: 27/29 flags, 6/6 output formats
```
<!-- ledger:end -->

- **cfn-lint's own fixtures** (`corpus/`), every rule: identical, as the block above says. 7 rules have no original
  case, because cfn-lint itself never prints them: the finding comes out under another id (`corpus/cases/README.md`).
- **Values that go through functions** (`scripts/gen_values.py`: parameters, `Fn::FindInMap`, `Fn::Select`, `Fn::Join`...,
  most of them wrong): on 900 generated templates cfnrs prints no line cfn-lint does not, and 14,982 of its 15,653 lines
  (95.7 %). What it misses is a warning about a value inside nested functions or conditions, or a property set
  through `Fn::If`.
- **On Linux, Windows and macOS**: CI installs cfn-lint 1.64.0 on each runner and compares every line of the fixture
  run (`scripts/compare.py`): 1,107 of 1,107 lines, same order, on all three systems. Linux and Windows run on every
  pull request; macOS on every change to main and every night (Intel), and on Apple silicon and Intel before every
  release, because GitHub's Apple silicon runners are scarce.
- **6,123 public templates from open-source repositories**, as people wrote them, default rules, against cfn-lint 1.64.0.
  cfn-lint reports 24,198 findings on them. cfnrs reports 23,836 of those (98.5 %), misses 362, and reports nothing
  cfn-lint does not. These numbers are from after the fixes described next.
  The second half (2,877 templates) was kept aside and run once before anyone looked at it. That first run was not
  clean: one template never finished, and four findings were wrong. All five are fixed in 0.2.4.
  Most of the misses are warnings about a value that goes through several functions or conditions (W1030, W1033, W1001).
  Run on Windows with the released file; the first half on Linux as well.
- **Over a million broken templates.** `scripts/mutate.py` and a condition generator break templates in one place each,
  and cfn-lint judges every variant: cfn-lint 1.61.0 judged about 1.67 million on Linux, Windows and ARM machines,
  cfn-lint 1.63.0 about 250,000 (1.29 million lines), cfn-lint 1.64.0 another 463,000 (2,371,325 lines: 1,943 missed, none added). cfnrs
  adds no line on any of them. It still misses about 0.1 % of cfn-lint's lines on these
  deliberately broken templates (mostly exotic `Fn::If`, `AWS::LanguageExtensions` and SAM shapes); each one becomes a test when fixed.
- **Templates written by a language model** (about 1,900, run through cfn-lint 1.61.0): no extra line.
- **The operating system matters, and is reproduced.** cfn-lint's output differs by system: the order of `E0002` lines
  follows the order the filesystem lists its rule files (NTFS on Windows, ext4 hashing on Linux, APFS name hashing on
  macOS), Windows prints `\r\n` and `\` in paths, and `glob` folds case there. cfnrs follows the system it runs on;
  `--cfn-lint-os linux|windows|macos` picks another, `--python-hash-seed N` reproduces `PYTHONHASHSEED=N` (the order of
  Python sets in some messages).

Full table: [LEDGER.md](LEDGER.md). What was learned by taking cfn-lint apart, and the design that follows: [DESIGN.md](DESIGN.md).

## Known differences

- Rules written in Python and loaded with `--append-rules DIR` are not run (cfnrs is not Python). cfnrs prints a line
  on stderr when the directory or a folder in it holds rule files (`[A-Za-z1-9]*.py`, as cfn-lint loads them), and
  the built-in rules run as usual. `--append-rules` with a Python module name (a plugin package) instead of a
  directory stops cfnrs with "No module named ...", as cfn-lint does when that module is not installed.
- `--update-specs`, `--update-iam-policies` and `--update-documentation` (cfn-lint maintainer commands that download
  new data or rewrite its docs) are not implemented; the data of cfn-lint 1.64.0 is built in.
- A SARIF report with two or more rules lists them in order of first appearance; cfn-lint lists them in the order of a
  Python `set`, which changes from run to run.
- On some templates cfn-lint itself stops with a Python traceback and reports nothing, for example a SAM template with
  both `200:` and `default:` under OpenAPI `responses`. cfnrs stops the same way when the resource graph is the reason,
  and otherwise goes on and reports what it finds.
- On templates broken on purpose, about 0.1 % of cfn-lint's lines are not reported yet (see above); none is added on the templates measured.
- On generated templates whose wrong values go through functions (`Fn::FindInMap`, `Fn::Select`, `Fn::Join`, nested
  conditions), 4.3 % of its lines, all warnings about such a value, are not reported yet.

## Extra checks (`--extra-rules`)

Off by default, so the output stays cfn-lint's. With `--extra-rules`, cfnrs also reports mistakes cfn-lint 1.64.0 lets
through. They use the 91xx ids no cfn-lint rule takes and behave like any rule (`-i W91`, `Metadata` `ignore_checks`,
exit code 4):

| Id | Reports |
|---|---|
| W9101 | an ingress rule from `0.0.0.0/0` or `::/0` to SSH, RDP, a database port, or every port |
| W9102 | a `String` parameter named like a password, secret, token or API key without `NoEcho: true` |
| W9103 | an RDS DB instance or cluster with `StorageEncrypted` missing or false |
| W9104 | an RDS DB instance with `PubliclyAccessible: true` |
| W9105 | `Effect: Allow` with `NotAction` or `NotResource` in a policy statement |
| W9106 | an unknown key in a rule or an assertion of `Rules`, with a "did you mean" |
| W9107 | a condition defined exactly like an earlier one |

`--keep-going` (cfnrs only): a template that stops cfn-lint's whole run (its `Metadata` names a region cfn-lint does not
know, or cfn-lint dies on it with a Python error) is skipped with an error line, and the others are reported; the exit
code then also carries 32.

## Fix suggestions (`--hints`)

cfn-lint already says "Did you mean 'BucketName'?" for a misspelt property. With `--hints`, cfnrs suggests a fix
wherever cfn-lint only lists what is allowed: a misspelt resource type, a `Ref` or `GetAtt` to a name that is not in the
template, a wrong attribute, a wrong allowed value. When nothing is close, it says so in plain words ("no resource
named 'MissingRole' in this template"). It also explains the YAML trap behind "True is not one of ['Enabled',
'Suspended']": an unquoted `On`, `Off`, `Yes` or `No` is read as a boolean. The note is added to the end of the message
in every format that prints messages (all but `quiet`).

```text
$ cfnrs --hints -f parseable template.yaml
template.yaml:13:5:13:9:E3006:Resource type 'AWS::SQS::Queu' does not exist in 'us-east-1' (did you mean 'AWS::SQS::Queue'?)
template.yaml:24:11:24:13:E1010:'Arnn' is not one of ['Arn', 'DomainName', ...] in ['us-east-1'] (did you mean 'Arn'?)
template.yaml:28:5:28:10:E6101:'Buckt' is not one of ['Env', 'Bucket', ...] (did you mean 'Bucket'?)
```

On [tests/hints/newcomer.yaml](tests/hints/newcomer.yaml), a template with the mistakes a newcomer makes:

```text
$ cfnrs --hints -f parseable newcomer.yaml
newcomer.yaml:7:9:7:15:E3030:True is not one of ['Enabled', 'Suspended'] (YAML reads the unquoted On as true; did you mean 'Enabled'?)
newcomer.yaml:9:9:9:27:E3030:True is not one of ['Enabled', 'Suspended'] (YAML reads the unquoted yes as true; did you mean 'Enabled'?)
newcomer.yaml:15:7:15:11:E1010:'MissingRole' is not one of ['Bucket', 'Fn', 'Q'] (no resource named 'MissingRole' in this template)
newcomer.yaml:19:9:19:13:E3030:False is not one of ['Active', 'PassThrough'] (YAML reads the unquoted Off as false; none of these words is a boolean)
newcomer.yaml:23:7:23:16:E1020:'NotThere' is not one of ['Bucket', 'Fn', 'Q', 'AWS::AccountId', 'AWS::NoValue', 'AWS::NotificationARNs', 'AWS::Partition', 'AWS::Region', 'AWS::StackId', 'AWS::StackName', 'AWS::URLSuffix'] (no parameter or resource named 'NotThere' in this template)
newcomer.yaml:24:7:24:16:E3012:'yes' is not of type 'boolean' (did you mean true?)
```

In a terminal, `cfnrs --help` first lists the options only cfnrs has, then prints cfn-lint's help unchanged.

## Findings on the pull request (GitHub Action)

The action marks errors and warnings on their lines in the pull request's "Files changed" view, with no SARIF upload
and no code scanning licence needed. It reads the default and `parseable` formats; use `-f parseable` so that a message
of several lines (a YAML syntax error) is marked too. GitHub shows at most 10 errors and 10 warnings per step this way;
for every finding, upload `-f sarif` to code scanning. `annotations: "false"` turns it off.

## Build and test

```bash
cargo build --release
cargo test --release
bash scripts/fetch_eco.sh                                # the 315 public templates of the real-world check (pinned commit)
python3 scripts/ledger.py --write                        # compare with cfn-lint's recorded output, regenerate LEDGER.md
python3 scripts/compare.py target/release/cfnrs          # compare with an installed cfn-lint 1.64.0, line by line
python3 scripts/compare.py target/release/cfnrs --json   # the same in -f json (paths, ends, parents)
```

## Contributing

Bug reports are most useful with the template (or the smallest part of it that shows the problem) and cfn-lint's output
for it: any line where cfnrs and cfn-lint 1.64.0 disagree is a bug. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

Rule ids, messages, resource schemas and the fixture templates come from cfn-lint (MIT-0). YAML parsing follows libyaml
through `libyaml-safer` (MIT). This project is not affiliated with Amazon Web Services. MIT licence.
