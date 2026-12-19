//! The resource provider schemas of cfn-lint (`data/schemas/providers` and `resources`), embedded compressed.
//!
//! `data/providers.bin` (built by `scripts/pack_schemas.py`, format described there) holds every region's type list and
//! every resource schema: 12 MB of JSON in under 2 MB. It is cut into small LZMA blocks and nothing is decompressed
//! until a template asks about a resource type: then the type names, the table of the one region asked about and only
//! the ~64 KB blocks holding the schemas it uses are decompressed, each once per process.
//! cfn-lint's `ProviderSchemaManager` semantics: SAM types exist in every region, a region without its own file reads
//! `us-east-1`, `Custom::*` is `AWS::CloudFormation::CustomResource` and `*::MODULE` is a module.
use crate::schema::{Json, parse_json};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

static PACK: &[u8] = include_bytes!("../data/providers.bin");

fn le(b: &[u8]) -> usize {
    b.iter().rev().fold(0, |n, x| (n << 8) | usize::from(*x))
}

/// The pack header: where each block lives and which schema ids a data block starts with.
struct Pack {
    regions: usize,
    /// First schema id of each data block, then the schema count.
    first: Vec<usize>,
    /// (start in `PACK`, compressed size, raw size) of every block: names, region tables, data blocks.
    blocks: Vec<(usize, usize, usize)>,
}

fn pack() -> &'static Pack {
    static P: OnceLock<Pack> = OnceLock::new();
    P.get_or_init(|| {
        assert_eq!(&PACK[..8], b"CFNRSPK2", "embedded schema pack");
        let (regions, data, schemas) = (le(&PACK[8..12]), le(&PACK[12..16]), le(&PACK[16..20]));
        let mut first: Vec<usize> = (0..data).map(|i| le(&PACK[20 + 2 * i..22 + 2 * i])).collect();
        first.push(schemas);
        let mut at = 20 + 2 * data;
        let total = 1 + regions + data;
        let mut start = at + 8 * total;
        let mut blocks = Vec::with_capacity(total);
        for _ in 0..total {
            let (c, raw) = (le(&PACK[at..at + 4]), le(&PACK[at + 4..at + 8]));
            blocks.push((start, c, raw));
            start += c;
            at += 8;
        }
        Pack { regions, first, blocks }
    })
}

fn block(i: usize) -> Vec<u8> {
    let (start, c, raw) = pack().blocks[i];
    crate::lzma::decode_raw(&PACK[start..start + c], raw).expect("embedded schema pack")
}

struct Index {
    /// Sorted type names: (start, length) in `raw`.
    types: Vec<(u32, u16)>,
    raw: Vec<u8>,
    regions: Vec<String>,
    /// Per region, once asked for, the schema id of each type (`u16::MAX`: the type is not in the region).
    tables: Vec<OnceLock<Vec<u16>>>,
}

impl Index {
    fn name(&self, i: usize) -> &[u8] {
        let (s, n) = self.types[i];
        &self.raw[s as usize..s as usize + n as usize]
    }
}

fn index() -> &'static Index {
    static I: OnceLock<Index> = OnceLock::new();
    I.get_or_init(|| {
        let raw = block(0);
        let count = le(&raw[..4]);
        let mut at = 4;
        let mut types = Vec::with_capacity(count);
        for _ in 0..count {
            let n = le(&raw[at..at + 2]);
            types.push(((at + 2) as u32, n as u16));
            at += 2 + n;
        }
        let mut regions = Vec::with_capacity(pack().regions);
        for _ in 0..pack().regions {
            let n = le(&raw[at..at + 1]);
            regions.push(String::from_utf8_lossy(&raw[at + 1..at + 1 + n]).into_owned());
            at += 1 + n;
        }
        Index { types, raw, regions, tables: (0..pack().regions).map(|_| OnceLock::new()).collect() }
    })
}

/// cfn-lint's `_normalize_resource_type`.
fn normalize(resource_type: &str) -> &str {
    if resource_type.starts_with("Custom::") {
        "AWS::CloudFormation::CustomResource"
    } else if resource_type.ends_with("::MODULE") {
        "Module"
    } else {
        resource_type
    }
}

/// The schema id of a type in a region (`None`: not there).
fn schema_id(region: &str, resource_type: &str) -> Option<usize> {
    let ix = index();
    let r = ix.regions.iter().position(|x| x == region).or_else(|| ix.regions.iter().position(|x| x == "us-east-1"))?;
    let (mut lo, mut hi) = (0, ix.types.len());
    let key = resource_type.as_bytes();
    let t = loop {
        if lo >= hi {
            return None;
        }
        let mid = (lo + hi) / 2;
        match ix.name(mid).cmp(key) {
            std::cmp::Ordering::Equal => break mid,
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    };
    let table = ix.tables[r].get_or_init(|| block(1 + r).as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect());
    let id = table[t];
    (id != u16::MAX).then_some(id as usize)
}

fn registry() -> &'static Mutex<HashMap<String, &'static Json>> {
    static R: OnceLock<Mutex<HashMap<String, &'static Json>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// cfn-lint 1.64 `Schema.__init__`: `ipv4-network` and `ipv6-network` become their non-strict formats everywhere in a
/// resource schema (the service keeps a CIDR with host bits set in its canonical form), except in the three types
/// whose CIDR format is meant strict (`_STRICT_NETWORK_TYPES`).
fn relax_network_formats_of(schema: &mut Json) {
    const STRICT: [&str; 3] = ["AWS::EC2::IPAMPool", "AWS::EC2::PrefixList", "AWS::EC2::TransitGatewayRoute"];
    if schema.get("typeName").and_then(Json::as_str).is_some_and(|t| STRICT.contains(&t)) {
        return;
    }
    fn relax(j: &mut Json) {
        match j {
            Json::Obj(o) => {
                for (k, v) in o.iter_mut() {
                    if k == "format"
                        && let Json::Str(f) = v
                    {
                        match f.as_str() {
                            "ipv4-network" => *f = "ipv4-network-non-strict".into(),
                            "ipv6-network" => *f = "ipv6-network-non-strict".into(),
                            _ => {}
                        }
                    }
                    relax(v);
                }
            }
            Json::Arr(a) => a.iter_mut().for_each(relax),
            _ => {}
        }
    }
    relax(schema);
}

fn registered(resource_type: &str) -> Option<&'static Json> {
    registry().lock().ok()?.get(resource_type).copied()
}

/// `load_registry_schemas`: every `*.json` below `path` is a resource schema filed under its `typeName`; a later one
/// replaces an earlier one (files of a directory in name order, then its subdirectories). `Err` is what the original
/// dies of: an unreadable or malformed file, a schema without a string `typeName`.
pub fn load_registry(path: &str) -> Result<(), String> {
    let mut dirs = vec![std::path::PathBuf::from(path)];
    while let Some(d) = dirs.pop() {
        let mut names: Vec<_> = std::fs::read_dir(&d).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        names.sort();
        let (sub, files): (Vec<_>, Vec<_>) = names.into_iter().partition(|p| p.is_dir());
        dirs.extend(sub.into_iter().rev());
        for f in files.iter().filter(|f| f.extension().is_some_and(|e| e == "json")) {
            let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
            let mut json = parse_json(&text).map_err(|_| format!("{}: not valid JSON", f.display()))?;
            relax_network_formats_of(&mut json);
            let schema: &'static Json = Box::leak(Box::new(json));
            let name = schema.get("typeName").and_then(Json::as_str).ok_or_else(|| format!("{}: KeyError: 'typeName'", f.display()))?;
            if let Ok(mut r) = registry().lock() {
                r.insert(name.to_string(), schema);
            }
        }
    }
    Ok(())
}

/// `resource_type in PROVIDER_SCHEMA_MANAGER.get_resource_types(region)` (the type as written, not normalized).
pub fn has_type(region: &str, resource_type: &str) -> bool {
    registered(resource_type).is_some() || schema_id(region, resource_type).is_some()
}

/// `get_resource_schemas_by_regions` puts `region` in the group whose schema for the type is us-east-1's own: a
/// registry schema covers every region; a region without the type is in no group. A region with no providers file
/// reads us-east-1's (`_load_provider_module`: me-south-1 in 1.63.0), as `schema_id` does. `--override-spec` can take
/// the type out of every region (`has_type_now`).
pub fn same_schema_as_default(region: &str, resource_type: &str) -> bool {
    if registered(resource_type).is_some() {
        return true;
    }
    let t = normalize(resource_type);
    has_type_now(region, resource_type) && schema_id(region, t).is_some_and(|id| schema_id("us-east-1", t) == Some(id))
}

/// The text of schema `id`: its data block, decompressed (every block used is kept, so a run over many templates
/// that jump between resource types decodes each block once).
fn schema_text(id: usize, last: &mut HashMap<usize, Vec<u8>>) -> Option<String> {
    let p = pack();
    let b = p.first.partition_point(|&f| f <= id) - 1;
    let raw = last.entry(b).or_insert_with(|| block(1 + p.regions + b));
    let (lo, hi) = (p.first[b], p.first[b + 1]);
    let mut at = 4 * (hi - lo);
    for k in lo..id {
        at += le(&raw[4 * (k - lo)..4 * (k - lo) + 4]);
    }
    let len = le(&raw[4 * (id - lo)..4 * (id - lo) + 4]);
    String::from_utf8(raw[at..at + len].to_vec()).ok()
}

/// The schema of a type in a region (`get_resource_schema`), parsed once and kept for the life of the process.
pub fn schema(region: &str, resource_type: &str) -> Option<&'static Json> {
    static MODULE: OnceLock<Json> = OnceLock::new();
    if let Some(s) = registered(resource_type) {
        return Some(s);
    }
    let t = normalize(resource_type);
    if t == "Module" {
        return Some(MODULE.get_or_init(|| parse_json(r#"{"additionalProperties":true,"type":"object","typeName":"Module"}"#).expect("schema")));
    }
    let id = schema_id(region, t)?;
    type Cache = (HashMap<usize, Vec<u8>>, HashMap<usize, &'static Json>);
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().ok()?;
    if let Some(s) = cache.1.get(&id) {
        return Some(s);
    }
    let text = schema_text(id, &mut cache.0)?;
    let mut json = parse_json(&text).ok()?;
    relax_network_formats_of(&mut json);
    let parsed: &'static Json = Box::leak(Box::new(json));
    cache.1.insert(id, parsed);
    Some(parsed)
}


/// What `--override-spec` did to the schemas: resource types taken out (`SchemaManager._removed_types`) and the schemas
/// that carry JSON patches, per region (a registry schema is one object shared by every region, filed under region "").
#[derive(Default)]
struct Ovr {
    removed: std::collections::HashSet<String>,
    patched: HashMap<(String, String), &'static Json>,
}

fn ovr() -> &'static Mutex<Ovr> {
    static O: OnceLock<Mutex<Ovr>> = OnceLock::new();
    O.get_or_init(Default::default)
}

/// The regions given with `-r` or in the configuration file (not the default): they win over a template's own.
static CLI_REGIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn set_cli_regions(regions: Vec<String>) {
    if let Ok(mut r) = CLI_REGIONS.lock() {
        *r = regions;
    }
}

static RUN_REGIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The regions cfn-lint checks a template in when the template names none (`ConfigMixIn.regions`): `-r` or
/// `.cfnlintrc`, `ALL_REGIONS` spelled out, else `AWS_REGION`, `AWS_DEFAULT_REGION`, us-east-1. Unlike
/// `cli_regions`, never empty once the run has started.
pub fn set_run_regions(regions: Vec<String>) {
    if let Ok(mut r) = RUN_REGIONS.lock() {
        *r = regions;
    }
    RUN_REGIONS_SET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

static RUN_REGIONS_SET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Changes whenever `set_run_regions` runs, for caches built from `run_regions`.
pub fn run_regions_generation() -> usize {
    RUN_REGIONS_SET.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn run_regions() -> Vec<String> {
    let r = RUN_REGIONS.lock().map(|r| r.clone()).unwrap_or_default();
    if r.is_empty() { vec!["us-east-1".to_string()] } else { r }
}

pub fn cli_regions() -> Vec<String> {
    CLI_REGIONS.lock().map(|r| r.clone()).unwrap_or_default()
}

type RuleConfig = Vec<(String, Vec<(String, String)>)>;

thread_local! {
    /// `--configure-rule`, `.cfnlintrc` and `Metadata` `configure_rules` of the template being checked, as rule -> settings.
    static RULE_CONFIG: std::cell::RefCell<RuleConfig> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn set_rule_config(c: RuleConfig) {
    RULE_CONFIG.with(|r| *r.borrow_mut() = c);
}

/// The values set for `rule`'s `name` (a repeated option adds to the list).
/// A file or Metadata value arrives as Python's `str()` of it (`'abc'`, `['a', 'b']`): its strings.
pub fn rule_values(rule: &str, name: &str) -> Vec<String> {
    let unquote = |v: &str| -> String { v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')).or_else(|| v.strip_prefix('"').and_then(|x| x.strip_suffix('"'))).unwrap_or(v).to_string() };
    let split = |v: &String| -> Vec<String> {
        match v.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            Some(inner) if inner.starts_with(['\'', '"']) => inner.split("', '").flat_map(|p| p.split("\", \"")).map(|p| unquote(&format!("'{}'", p.trim_matches(['\'', '"'])))).collect(),
            _ => vec![unquote(v)],
        }
    };
    RULE_CONFIG.with(|r| r.borrow().iter().filter(|(k, _)| k == rule).flat_map(|(_, s)| s.iter().filter(|(n, _)| n == name).flat_map(|(_, v)| split(v))).collect())
}

/// `bool_compare(value, True)` of the last value set: a boolean setting (E3012 `strict`).
pub fn rule_flag(rule: &str, name: &str) -> bool {
    rule_values(rule, name).last().is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// Whether some configuration touches what this build cannot yet apply (anything but E3012 `strict`, E3031 `exceptions`).
pub fn rule_config_unported() -> bool {
    // `CloudFormationLintRule.configure` sets only the keys of the rule's `config_definition`; any other key is ignored
    // (pc-205 lo/007653 `E3012: {strict: true, UpdatePolicy: ...}`)
    const DEFINED: [(&str, &str); 14] = [
        ("I4010", "additional_incidental_patterns"), ("I4010", "additional_low_value_types"), ("W4012", "additional_incidental_patterns"),
        ("W4011", "additional_incidental_patterns"), ("E3019", "exceptions"), ("I3042", "accountId"), ("I3042", "partition"),
        ("I3042", "region"), ("E3012", "strict"), ("E3031", "exceptions"), ("E1029", "custom_excludes"), ("E1001", "sections"),
        ("W4011", "additional_incidental_patterns"), ("W4012", "additional_incidental_patterns"),
    ];
    RULE_CONFIG.with(|r| {
        r.borrow().iter().any(|(k, s)| {
            s.iter().any(|(n, _)| {
                DEFINED.contains(&(k.as_str(), n.as_str())) && !matches!((k.as_str(), n.as_str()), ("E3012", "strict") | ("E3031", "exceptions") | ("E1001", "sections"))
            })
        })
    })
}

static OVERRIDE_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn override_on() -> bool {
    OVERRIDE_ON.load(std::sync::atomic::Ordering::Relaxed)
}

/// `get_resource_types(region)` before any override: provider types of the region, then registry types.
pub fn all_types(region: &str) -> Vec<String> {
    let ix = index();
    let r = ix.regions.iter().position(|x| x == region).or_else(|| ix.regions.iter().position(|x| x == "us-east-1")).unwrap_or(0);
    let table = ix.tables[r].get_or_init(|| block(1 + r).as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect());
    let mut out: Vec<String> = (0..ix.types.len()).filter(|&t| table[t] != u16::MAX).map(|t| String::from_utf8_lossy(ix.name(t)).into_owned()).collect();
    out.extend(registry().lock().map(|r| r.keys().cloned().collect::<Vec<_>>()).unwrap_or_default());
    out
}

/// A `*` pattern of the override spec: `re.compile(p.replace("*", "(.*)") + "$")` used with `re.match`.
fn type_pattern(p: &str) -> Result<crate::pyre::Regex, String> {
    crate::pyre::Regex::new(&format!("\\A(?:{}$)", p.replace('*', "(.*)"))).map_err(|e| format!("re.PatternError: {e}"))
}

/// The strings a spec list is iterated as (`for x in value`): a list, a text (its characters) or an object (its keys).
fn spec_list(v: Option<&Json>, falsy_is_empty: bool) -> Result<Vec<String>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(Json::Null | Json::Bool(false) | Json::Int(0)) if falsy_is_empty => Ok(Vec::new()),
        Some(Json::Arr(a)) => a.iter().map(|x| x.as_str().map(String::from).ok_or_else(|| "AttributeError: not a string".to_string())).collect(),
        Some(Json::Str(s)) => Ok(s.chars().map(String::from).collect()),
        Some(Json::Obj(e)) => Ok(e.iter().map(|(k, _)| k.clone()).collect()),
        Some(_) => Err("TypeError: object is not iterable".into()),
    }
}

/// `--override-spec`: the original's `schema_patch.patch(filename, regions)` on the text of the file (an object).
/// IncludeResourceTypes / ExcludeResourceTypes take types out for good (E3006 then, in every region); Patches are JSON
/// patches on the schema of a type, applied once per region. `Err` is the reason the original stops with (exit 1).
pub fn override_spec(text: &str, regions: &[String]) -> Result<(), String> {
    let spec = parse_json(text).map_err(|_| "malformed".to_string())?;
    let (inc, exc) = (spec_list(spec.get("IncludeResourceTypes"), true)?, spec_list(spec.get("ExcludeResourceTypes"), false)?);
    let patches = match spec.get("Patches") {
        None => Vec::new(),
        Some(Json::Obj(e)) => e.clone(),
        Some(_) => return Err("AttributeError: Patches has no items".into()),
    };
    let inc = inc.iter().map(|p| type_pattern(p)).collect::<Result<Vec<_>, _>>()?;
    let exc = exc.iter().map(|p| type_pattern(p)).collect::<Result<Vec<_>, _>>()?;
    OVERRIDE_ON.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut o = ovr().lock().map_err(|e| e.to_string())?;
    for region in regions {
        for t in all_types(region) {
            if !(inc.is_empty() || inc.iter().any(|r| r.search(&t))) || exc.iter().any(|r| r.search(&t)) {
                o.removed.insert(t);
            }
        }
        for (name, ops) in &patches {
            let from_registry = registered(name).is_some();
            let key = if from_registry { (String::new(), name.clone()) } else { (region.clone(), normalize(name).to_string()) };
            if o.removed.contains(&key.1) || key.1 == "Module" || !(from_registry || schema_id(region, &key.1).is_some()) {
                continue;
            }
            let base = match o.patched.get(&key) {
                Some(s) => Some(*s),
                None if from_registry => registered(name),
                None => schema(region, name),
            };
            let Some(base) = base else { continue };
            let mut doc = base.clone();
            crate::jsonpatch::apply(&mut doc, ops).map_err(|e| format!("Error applying patch for {}: {e}", key.1))?;
            o.patched.insert(key, Box::leak(Box::new(doc)));
        }
    }
    Ok(())
}

/// `has_type`, with the types `--override-spec` took out (registry types stay, as in the original).
/// The type is a provider type of some region cfn-lint knows (for `--hints`: a type missing only from the linted
/// region is not a typo).
pub fn exists_in_any_region(resource_type: &str) -> bool {
    let t = normalize(resource_type);
    index().regions.iter().any(|r| schema_id(r, t).is_some())
}

pub fn has_type_now(region: &str, resource_type: &str) -> bool {
    if override_on() && registered(resource_type).is_none() && ovr().lock().is_ok_and(|o| o.removed.contains(resource_type)) {
        return false;
    }
    has_type(region, resource_type)
}

/// `get_resource_schemas_by_regions` has nothing for a `::MODULE` type that is not registered: the providers list
/// no `Module`, so E3002 validates nothing under its `Properties` (pc_70: `Properties: {Fn::ToJsonString: 1}` is silent).
pub fn module_unlisted(resource_type: &str) -> bool {
    normalize(resource_type) == "Module" && registered(resource_type).is_none()
}

/// `schema`, with `--override-spec` applied (a removed type has none, a patched one is the patched schema).
pub fn schema_now(region: &str, resource_type: &str) -> Option<&'static Json> {
    if override_on() {
        let o = ovr().lock().ok()?;
        let key = if registered(resource_type).is_some() { (String::new(), resource_type.to_string()) } else { (region.to_string(), normalize(resource_type).to_string()) };
        if o.removed.contains(&key.1) {
            return None;
        }
        if let Some(s) = o.patched.get(&key) {
            return Some(s);
        }
    }
    schema(region, resource_type)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_block_decodes_and_every_schema_parses() {
        let ix = index();
        assert_eq!((ix.regions.len(), ix.types.len()), (45, 2002));
        let mut last = HashMap::new();
        for id in 0..*pack().first.last().unwrap() {
            let s = parse_json(&schema_text(id, &mut last).unwrap()).unwrap();
            assert!(s.get("typeName").is_some());
        }
        for r in 0..ix.regions.len() {
            let t = ix.tables[r].get_or_init(|| block(1 + r).as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect());
            assert_eq!(t.len(), ix.types.len());
        }
    }

    #[test]
    fn lookups_follow_cfn_lint() {
        assert!(has_type("us-east-1", "AWS::S3::Bucket"));
        assert!(has_type("eu-west-1", "AWS::Serverless::Function"));
        assert!(has_type("no-such-region", "AWS::S3::Bucket"));
        assert!(!has_type("us-east-1", "AWS::S3::Bukket"));
        assert!(!has_type("us-east-1", "Custom::Thing"));
        let s = schema("us-east-1", "Custom::Thing").unwrap();
        assert_eq!(s.get("typeName").and_then(Json::as_str), Some("AWS::CloudFormation::CustomResource"));
        assert_eq!(schema("us-east-1", "My::Org::Thing::MODULE").unwrap().get("typeName").and_then(Json::as_str), Some("Module"));
        assert_eq!(schema("us-east-1", "AWS::S3::Bucket").unwrap().get("typeName").and_then(Json::as_str), Some("AWS::S3::Bucket"));
    }
}
