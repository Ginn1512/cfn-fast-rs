# Design notes: what cfn-lint is made of, and how cfnrs is built to beat it

Every number here was measured on cfn-lint 1.61.0, when the design was made (4-vCPU Linux container, bytecode
precompiled), or read from its source with `ast`; cfnrs now follows cfn-lint 1.63.0. The rule inventory is in `oracle/rule-map.json`.

## What the original is made of

| Part | Size |
|---|---|
| Python source | 37,500 lines |
| Installed package | 155 MB with dependencies; cfn-lint itself 38 MB |
| Schema data | 2,145 JSON files |
| Rules | 330 |

The 330 rules by base class:

| Kind | Rules | What it means for a port |
|---|---|---|
| `CfnLintJsonSchema` | 111 | a JSON schema plus the paths it applies to: data, once the engine exists |
| `CfnLintJsonSchemaRegional` | 19 | the same, with one schema per region |
| `CfnLintKeyword` | 54 | custom code hooked on template paths |
| `BaseFn` | 22 | one per intrinsic function (`Fn::Sub`, `Ref`, ...) |
| `FormatKeyword` | 15 | string formats (AMI id, security group id, ...) |
| `CloudFormationLintRule` and others | 109 | 27 walk the whole template by hand; the rest plug into the engine |

So about 130 rules are not code. They are schemas, and the schemas are MIT-0 data cfnrs can read as they are.

## Where the original spends its time

`cfn-lint --version` takes 0.6 s. Import time, by top-level package:

| Package | Import time |
|---|---|
| sympy (symbolic maths, used to reason about `Conditions`) | 285 ms |
| networkx (graph library, used for resource dependencies) | 77 ms |
| cfn-lint's own modules | 46 ms |
| mpmath (pulled in by sympy) | 29 ms |

Roughly 70% of start-up is importing two general-purpose libraries for two narrow jobs.

## Decisions that follow

1. **Same parser as the original.** YAML goes through a Rust port of libyaml, the C library cfn-lint parses with.
   Positions and syntax-error messages then match by construction. A YAML 1.2 parser gave different messages and columns.
2. **Engine first, rules second.** Port cfn-lint's JSON-schema validator with its CloudFormation extensions once, then
   load the ~130 schema rules as data. Porting rule by rule would repeat the engine 130 times.
3. **No general-purpose maths or graph library.** Conditions need satisfiability over a handful of boolean variables:
   a small truth-table or SAT routine. Dependencies need adjacency lists.
4. **Data is embedded and shared.** 2,145 schema files, many near-identical across regions, ship inside the binary
   deduplicated and compressed, and are parsed on first use only.
5. **Hostile input is part of the contract.** The original caps alias expansion at 250,000 nodes; cfnrs counts nodes the
   same way and stops copying at the cap. The ledger caught this: a 638-byte fixture took 1.4 s before the cap existed.
6. **Nothing is claimed that the ledger does not show.** `scripts/ledger.py` is the only source of numbers.

## Known debts

- An alias is copied, not shared. A template that leans on aliases up to the cap peaks near 36 MB. Sharing nodes fixes it.
- `AWS::LanguageExtensions` (`Fn::ForEach`) and SAM transforms are not fully expanded: they account for much of the
  0.1 % of cfn-lint's lines still missed on deliberately broken templates.
- 191 rules never fired on the fixture corpus at first. Single-rule cases (`corpus/cases`), public templates and
  mutations brought that down to 15 rules without an original case (`LEDGER.md`).

## Method, borrowed

- Obligation ledger, original cases, fail-closed coverage: from the reconstruction commands of REA (morluto/rea).
- The original as oracle, wired in from the first commit: the approach described for JustHTML and its ports
  (simonwillison.net, December 2025).
- Checking against a corpus of real-world files, not only fixtures: ruff's ecosystem check.
