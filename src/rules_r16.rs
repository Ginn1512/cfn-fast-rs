//! Branch 80: rules only a user schema reaches (cfn-lint 1.61.0, cases in tests/r16/).
//! E3040 `ReadOnly` is registered for the `cfnLint` keyword `*`, which no packaged path joins to: a registry schema
//! (`--registry-schemas`) or an `--override-spec` patch that writes `"cfnLint": ["*"]` on a property calls it.
use crate::schema::{Ctx, Inst, Json, VError};

/// Python's `type(x).__name__` for a schema value (what an exception message names).
pub fn py_type(j: &Json) -> &'static str {
    match j {
        Json::Null => "NoneType",
        Json::Bool(_) => "bool",
        Json::Int(_) => "int",
        Json::Float(_) => "float",
        Json::Str(_) => "str",
        Json::Arr(_) => "list",
        Json::Obj(_) => "dict",
    }
}

/// `ReadOnly.validate`: under `Resources/*/Properties`, a property listed in the schema's `readOnlyProperties`.
pub fn e3040<'t>(root: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let p = &ctx.cfn_path;
    if p.len() < 3 || &*p[0] != "Resources" || &*p[2] != "Properties" {
        return Vec::new();
    }
    let ptr = format!("/properties/{}", p[3..].join("/"));
    let listed = match root.get("readOnlyProperties") {
        Some(Json::Arr(a)) => a.iter().any(|x| x.as_str() == Some(ptr.as_str())),
        Some(Json::Str(s)) => s.contains(&ptr),
        Some(Json::Obj(o)) => o.iter().any(|(k, _)| *k == ptr),
        _ => false,
    };
    if !listed {
        return Vec::new();
    }
    let _ = inst;
    let mut e = VError::new(format!("Read only properties are not allowed ({})", crate::load::py_repr(&p[p.len() - 1])));
    e.rule = Some("E3040");
    vec![e]
}
