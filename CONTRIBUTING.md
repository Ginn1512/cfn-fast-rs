# Contributing

Thank you for helping. CFN-Fast-RS has one rule: **its output is cfn-lint 1.63.0's output.** Any line where the two
disagree (a missing line, an extra line, a different message, position, order or exit code) is a bug, on any system.

## Reporting a difference

Open an issue with:

1. the template, or the smallest part of it that still shows the difference;
2. the command you ran (`cfnrs ...`) and your system (Linux, macOS, Windows);
3. both outputs: `cfnrs -f parseable <file>` and `cfn-lint -f parseable <file>` (cfn-lint 1.63.0).

An extra line (cfnrs reports something cfn-lint does not) is treated first: cfnrs must never report what cfn-lint
does not.

## Changing the code

```bash
cargo build --release
cargo test --release                                   # every test compares with cfn-lint's recorded output
cargo clippy --release --tests -- -D warnings
python3 scripts/ledger.py                              # the rule ledger: must stay at "extra: 0"
python3 scripts/compare.py target/release/cfnrs        # needs cfn-lint 1.63.0 installed
```

A fix comes with a test: the template that showed the difference and cfn-lint's output for it, so it cannot come back.
Behaviour is taken from cfn-lint's code and output, never guessed; say in the commit which cfn-lint line or output it
follows.

## Extra rules

New checks that cfn-lint does not have go under `--extra-rules`, with an id in the 91xx range, so that the default output
stays exactly cfn-lint's.

## Licence

By contributing you agree that your contribution is licensed under the MIT licence of this project.
