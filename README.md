# <img src="docs/logo.svg" width="40" height="40" alt="" align="top"> CFN-Fast-RS

[![ci](https://github.com/Ginn1512/cfn-fast-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Ginn1512/cfn-fast-rs/actions/workflows/ci.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

**A drop-in, line-for-line compatible replacement for [cfn-lint](https://github.com/aws-cloudformation/cfn-lint), written in Rust.**
Same rule ids, same messages, same line and column, same order, same exit code: swap `cfn-lint` for `cfnrs` and nothing
else in your pipeline changes, except that it finishes in a fraction of the time.

Package `cfn-fast-rs`, command `cfnrs`. Matches cfn-lint **1.61.0**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/bench-dark.svg">
  <img alt="cfnrs against cfn-lint 1.61.0: 0.57 s vs 30.3 s on 300 AWS sample templates, 13.6 MB vs 122 MB peak memory, 4.1 MB vs 166 MB installed" src="docs/bench-light.svg" width="760">
</picture>

| | cfn-lint 1.61.0 | cfnrs | |
|---|---|---|---|
| install | 166 MB (Python + packages) | **4.1 MB**, one file, no runtime | 40× smaller |
| start-up (`--version`) | 554 ms · 71 MB | **2 ms** · 11.5 MB | ~275× |
| one 5 KB template | 895 ms · 120 MB | **17 ms** · 11.5 MB | ~53× |
| one 58 KB template | 1.39 s · 122 MB | **58 ms** · 13.6 MB | ~24× |
| 300 templates of [aws-cloudformation-templates](https://github.com/aws-cloudformation/aws-cloudformation-templates) | 30.3 s | **0.57 s** | ~53× |

Same 4-vCPU Linux machine, median of several runs, cfn-lint with bytecode precompiled. On the 300 real templates both
print the same 1,131 lines in the same order. Reproduce with `python3 scripts/bench.py -- <command>`.

<img alt="cfn-lint and cfnrs print the same three findings for the Explode macro example; cfn-lint takes 0.871 s, cfnrs 0.009 s" src="docs/terminal.svg" width="720">

The `Explode` macro example of aws-cloudformation-templates, run once with each tool on the same machine.

## Install

Prebuilt binaries for Linux (x86_64, aarch64; static), macOS (Apple silicon, Intel) and Windows are attached to each
[release](https://github.com/Ginn1512/cfn-fast-rs/releases), with `SHA256SUMS`. One file, nothing else to install:

```bash
curl -fsSLo cfnrs https://github.com/Ginn1512/cfn-fast-rs/releases/download/v0.1.0/cfnrs-x86_64-unknown-linux-musl
chmod +x cfnrs && ./cfnrs --version
```

Or build it (Rust 1.88 or newer):

```bash
cargo install --git https://github.com/Ginn1512/cfn-fast-rs --tag v0.1.0 --locked
```

## Use

Exactly as cfn-lint: same flags, same configuration files (`.cfnlintrc`, `Metadata: cfn-lint`), same output formats.

```bash
cfnrs template.yaml
cfnrs -f parseable -i W3005 -- "templates/**/*.yaml"
cfnrs -f sarif -o results.sarif templates/      # default, quiet, parseable, pretty, json, junit, sarif
```

**GitHub Actions**

```yaml
- uses: Ginn1512/cfn-fast-rs@v0.1.0
  with:
    args: "templates/**/*.yaml"
```

**pre-commit**

```yaml
- repo: https://github.com/Ginn1512/cfn-fast-rs
  rev: v0.1.0
  hooks:
    - id: cfnrs
```

## How compatibility is proven

cfn-lint itself is the oracle; nothing counts until its output is reproduced exactly. Every number below comes from
running cfn-lint 1.61.0 and cfnrs on the same files and comparing every line.

<!-- ledger:start -->
```text
cfn-lint 1.61.0 on 428 templates (260 fixtures + 168 single-rule cases): 1507 findings by default, 2619 with every rule enabled
rules: 330 in cfn-lint · proven 318 · partial 0 · wrong 0 · mutants-only 0 · not-started 0 · no-original-case 12
findings reproduced exactly: 1507/1507 = 100.0% · extra: 0 · missed in implemented rules: 0
every rule switched on (--include-checks I --include-experimental): 2619/2619 exact · extra: 0 · missed in implemented rules: 0
command line: 27/29 flags, 6/6 output formats
```
<!-- ledger:end -->

- **cfn-lint's own fixtures** (`corpus/`), every rule: identical, as the block above says. The 12 rules without an
  original case cannot fire in 1.61.0; `corpus/cases/README.md` shows why, from cfn-lint's own code.
- **Every pull request, on Linux, Windows and macOS**: CI installs cfn-lint 1.61.0 on each runner and compares every line
  of the fixture run (`scripts/compare.py`): 1,110 of 1,110 lines, same order, on all three systems.
- **Millions of broken templates.** `scripts/mutate.py` and a condition generator break templates in one place each;
  cfn-lint judged every variant on Linux, on Windows and on ARM machines: over 3 million so far. cfnrs prints **no line
  cfn-lint does not** on any of them. It still misses about 0.1 % of cfn-lint's lines on these deliberately broken
  templates (mostly exotic `Fn::If`, `AWS::LanguageExtensions` and SAM shapes); each one becomes a test when fixed.
- **Templates written by a language model** (about 2,000, run through cfn-lint): no extra line.
- **The operating system matters, and is reproduced.** cfn-lint's output differs by system: the order of `E0002` lines
  follows the order the filesystem lists its rule files (NTFS on Windows, ext4 hashing on Linux, APFS name hashing on
  macOS), Windows prints `\r\n` and `\` in paths, and `glob` folds case there. cfnrs follows the system it runs on;
  `--cfn-lint-os linux|windows|macos` picks another, `--python-hash-seed N` reproduces `PYTHONHASHSEED=N` (the order of
  Python sets in some messages).

Full table: [LEDGER.md](LEDGER.md). What was learned by taking cfn-lint apart, and the design that follows: [DESIGN.md](DESIGN.md).

## Known differences

- `--update-specs` and `--update-iam-policies` (cfn-lint maintainer commands that download new data) are not
  implemented; the resource schemas of cfn-lint 1.61.0 are built in.
- A SARIF report with two or more rules lists them in order of first appearance; cfn-lint lists them in the order of a
  Python `set`, which changes from run to run.
- On templates broken on purpose, about 0.1 % of cfn-lint's lines are not reported yet (see above). Never an extra one.

## Extra checks (`--extra-rules`)

Off by default, so the output stays cfn-lint's. With `--extra-rules`, cfnrs also reports mistakes cfn-lint 1.61.0 lets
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

`--keep-going` (cfnrs only): a template whose `Metadata` names a region cfn-lint does not know is skipped with the same
error line instead of stopping the whole run; the exit code then also carries 32.

## Build and test

```bash
cargo build --release
cargo test --release
python3 scripts/ledger.py --write                        # compare with cfn-lint's recorded output, regenerate LEDGER.md
python3 scripts/compare.py target/release/cfnrs          # compare with an installed cfn-lint 1.61.0, line by line
```

## Contributing

Bug reports are most useful with the template (or the smallest part of it that shows the problem) and cfn-lint's output
for it: any line where cfnrs and cfn-lint 1.61.0 disagree is a bug. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

Rule ids, messages, resource schemas and the fixture templates come from cfn-lint (MIT-0). YAML parsing follows libyaml
through `libyaml-safer` (MIT). This project is not affiliated with Amazon Web Services. MIT licence.
