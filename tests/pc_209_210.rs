//! Gaps the PC lots 205–210 found, now closed (cfn-lint 1.61.0 output in tests/pc_209_210/<x>.out, PYTHONHASHSEED=0,
//! compared line by line and in order): a `::MODULE` resource adds `^name.+` to the refs (`anyOf`: E1020 with E3030
//! and E3031 under it); the errors under a nested function error keep their children (`Fn::Sub` in
//! `Fn::ImportValue`, E1016/E1019 + E3030/E3031); E3019 with a condition cfn-lint could not build (no scenario for
//! a pair that needs it); `CreationPolicy` on a resource without a string `Type` (KeyError of `context.resources`);
//! `configure_rules` that is applied (E3012 strict) leaves the keyword rules on; E3701 with `Fn::If` in the stages
//! when no output artifact of that name came before; W1030 of a pseudo parameter against `enum` (no `value_path`,
//! the error stays on the `Ref`); E3039 played out over the `Fn::If` scenarios (an unknown condition keeps the value);
//! E3004 through a resource without `Type` (`get("Type", "")`: still a typed node); the errors of a function inside
//! `Fn::Equals` in `Conditions` under E8003 (or the outer `Fn::And`/`Fn::Not`/`Fn::Or` rule), in walk order; E3023
//! `format` of `ResourceRecords` once, at the positions cfn-lint gives after a null item (lot 211 lo/024107); E3026 does
//! not follow a `Ref` to a resource without `Type`, and on Linux E3724's `IgnoreGlobals` lines come before its `Globals`
//! schema lines (E1001 is the last rule loaded there; Linux lot 3002); a `Mappings` that is not a mapping makes the
//! language-extensions `Fn::FindInMap` raise (`.keys()` in the `except`): E0001 only (lot 212); E3701 under `Fn::If`
//! pins each branch's condition (a name in both branches of one condition is no duplicate, an unconditioned one is: lot
//! 213); W1030 of `Ref AWS::Region` in an `Fn::If` `UpdatePolicy` branch whose condition compares the region (lot 213); E1029 in a SAM template (1.61.0 only merges its Globals) and the second
//! walk of `Globals` from the root (a path that is not there sits at 1:1, an empty one spans the template); E5001 Tags
//! before CreationPolicy (Linux lot 4002); W1001 out of a resource whose `Type` is not a string (no graph node: "Nones/..."
//! at 1:1) and beside a resource that is not a mapping no edge reaches (lot 213); W1030 of a parameter whose `AllowedValues` is a string (each character a value, the
//! error on the `AllowedValues` key) and of a `Ref` that is the index of an `Fn::Select` (lot 207); E0002 of E3026 when the replication group's `Fn::If` names a condition
//! cfn-lint could not build (no scenario: `None.get`) and of E3019 for a resource whose `Condition` is a mapping (lot 205); a function as the value of a `Ref` is checked as a function (`Fn::GetAtt`
//! errors as E1020), and W1020 keeps its id inside `Ref`, `Fn::Join`, `Fn::Base64` (lot 205 lo/010774); E3026 with a null `Fn::If` branch in `CacheParameterGroupName` raises in that
//! resource only (`get_values` returns None to `extend`; Linux lot 3012); W2010 inside `Fn::Join` only through its list at [1]
//! (Linux lot 3016); E8004 names no condition when a scalar `AllowedValues` empties the context's conditions (lot 3022).
use std::process::Command;

#[test]
fn pc_209_210_gaps_closed() {
    let dir = format!("{}/tests/pc_209_210", env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    // a name met twice means a new fixture overwrote an old one (10/12: e3039if.json)
    let all = ["module.yaml", "subctx.json", "e3019.json", "creation.json", "cfgrules.json", "e3701.json", "w1030.yaml", "e3039if.json", "e3004.json", "e8003.json", "e8004.json", "rrnull.yaml", "e3026ref.json", "e3724ord.json", "mapint.json", "e3701if.json", "w1030if.json", "e1029sam.json", "e1029glob.json", "e5001ord.json", "w1001nones.json", "w1001bad.json", "avstr.json", "selidx.json", "e3026nil.json", "e3019dict.json", "refin.json", "e3026null.json", "w2010join.yaml", "e8004av.json", "e3064brk.json", "e3039raise.json", "ifnull.json", "nestif.json", "e3050prop.json", "i3100sam.json", "lenomap.json", "getattif.yaml", "e3039null.json", "ifnulliam.json", "refifin.yaml", "refifin2.yaml", "subint.yaml", "sgstr.yaml", "refint.yaml", "dupnum.yaml", "lefim.yaml", "leintkey.yaml", "rulebool.json", "rulesrq.json", "rulesrq2.json", "rulesdyn.json", "e3022g.yaml", "gastack.yaml", "lenlang.yaml", "dynmeta.yaml", "w1030iam.yaml", "w1030reg.yaml", "fimle4.yaml", "fimleif.yaml", "gadyn.yaml", "azmax.yaml", "rulesam.yaml", "rulesam2.yaml"];
    // snsmiss.yaml: cfn-lint 1.63.0 prints nothing (1.61.0 printed 40 lines for the `Fn::GetAtt` to a missing resource in
    // a SAM `Events` entry); cfnrs still prints 1.61's lines. Open: kept out until the cause is found (snsmiss.out is 1.63's)
    let mut seen = std::collections::HashSet::new();
    assert!(all.iter().all(|x| seen.insert(*x)), "fixture names must be unique");
    for x in all {
        let out = Command::new(bin).current_dir(&dir).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable", x]).output().unwrap();
        let got = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        let want = std::fs::read_to_string(format!("{dir}/{}.out", x.split('.').next().unwrap())).unwrap();
        assert_eq!(got, want, "{x}");
    }
}
