//! RFC 6902 JSON Patch on a schema, the way cfn-lint's `Schema.patch` applies one (`jsonpatch.JsonPatch(patches).apply(schema,
//! in_place=True)`, result discarded): `add remove replace move copy test`. A patch that touches the whole document (path
//! `""`) therefore changes nothing, and any failure is an `Err` (cfn-lint stops with `SchemaPatchError`).
use crate::schema::Json;

fn pointer(text: &str) -> Result<Vec<String>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = text.strip_prefix('/') else { return Err(format!("location must start with / '{text}'")) };
    let mut out = Vec::new();
    for raw in rest.split('/') {
        let b = raw.as_bytes();
        if (0..b.len()).any(|i| b[i] == b'~' && !matches!(b.get(i + 1), Some(b'0' | b'1'))) {
            return Err(format!("Found invalid escape in {raw}"));
        }
        out.push(raw.replace("~1", "/").replace("~0", "~"));
    }
    Ok(out)
}

/// `_RE_ARRAY_INDEX` (`0|[1-9][0-9]*`) as an index.
fn index(part: &str) -> Result<usize, String> {
    let ok = part == "0" || part.as_bytes().first().is_some_and(|c| (b'1'..=b'9').contains(c)) && part.bytes().all(|c| c.is_ascii_digit());
    ok.then(|| part.parse::<usize>().ok()).flatten().ok_or_else(|| format!("'{part}' is not a valid sequence index"))
}

fn walk<'a>(doc: &'a mut Json, part: &str) -> Result<&'a mut Json, String> {
    match doc {
        Json::Obj(e) => e.iter_mut().find(|(k, _)| k == part).map(|(_, v)| v).ok_or_else(|| format!("member '{part}' not found")),
        Json::Arr(a) => {
            let i = index(part)?;
            a.get_mut(i).ok_or_else(|| format!("index '{part}' is out of bounds"))
        }
        _ => Err(format!("Cannot apply token '{part}' to a non-container")),
    }
}

/// The container holding the last step of `parts` (which must not be empty).
fn parent<'a>(doc: &'a mut Json, parts: &[String]) -> Result<&'a mut Json, String> {
    let mut cur = doc;
    for p in &parts[..parts.len() - 1] {
        cur = walk(cur, p)?;
    }
    Ok(cur)
}

fn add(doc: &mut Json, parts: &[String], value: Json) -> Result<(), String> {
    let Some(last) = parts.last() else { return Ok(()) };
    match parent(doc, parts)? {
        Json::Arr(a) => {
            if last == "-" {
                a.push(value);
            } else {
                let i = index(last)?;
                if i > a.len() {
                    return Err("can't insert outside of list".into());
                }
                a.insert(i, value);
            }
        }
        Json::Obj(e) => match e.iter_mut().find(|(k, _)| k == last) {
            Some(slot) => slot.1 = value,
            None => e.push((last.clone(), value)),
        },
        _ => return Err(format!("unable to fully resolve json pointer, part {last}")),
    }
    Ok(())
}

fn remove(doc: &mut Json, parts: &[String]) -> Result<(), String> {
    let Some(last) = parts.last() else { return Err("can't remove the whole document".into()) };
    match parent(doc, parts)? {
        Json::Arr(a) => {
            let i = index(last)?;
            if i >= a.len() {
                return Err(format!("can't remove a non-existent object '{last}'"));
            }
            a.remove(i);
        }
        Json::Obj(e) => {
            let at = e.iter().position(|(k, _)| k == last).ok_or_else(|| format!("can't remove a non-existent object '{last}'"))?;
            e.remove(at);
        }
        _ => return Err(format!("Cannot apply token '{last}' to a non-container")),
    }
    Ok(())
}

/// The value at a location that has to exist (`None`: the whole document).
fn existing(doc: &mut Json, parts: &[String]) -> Result<Json, String> {
    let Some(last) = parts.last() else { return Ok(doc.clone()) };
    let p = parent(doc, parts)?;
    if last == "-" && matches!(p, Json::Arr(_)) {
        return Err("invalid array index '-'".into());
    }
    walk(p, last).map(|v| v.clone())
}

fn equal(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Bool(x), Json::Bool(y)) => x == y,
        (Json::Bool(_), _) | (_, Json::Bool(_)) => false,
        (Json::Int(x), Json::Float(y)) | (Json::Float(y), Json::Int(x)) => *x as f64 == *y,
        (Json::Arr(x), Json::Arr(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equal(p, q)),
        (Json::Obj(x), Json::Obj(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && equal(v, v2))),
        _ => a == b,
    }
}

/// Apply `patch` (a list of operations) to `doc`; `Err` carries the reason.
pub fn apply(doc: &mut Json, patch: &Json) -> Result<(), String> {
    let Json::Arr(ops) = patch else { return Err("Document is expected to be sequence of operations".into()) };
    // the constructor checks every operation before the first one runs
    let mut checked = Vec::new();
    for o in ops {
        if !matches!(o, Json::Obj(_)) {
            return Err("Operation must be an object".into());
        }
        let op = o.get("op").ok_or("Operation does not contain 'op' member")?.as_str().ok_or("Operation's op must be a string")?;
        if !["add", "remove", "replace", "move", "copy", "test"].contains(&op) {
            return Err(format!("Unknown operation '{op}'"));
        }
        let path = o.get("path").ok_or("Operation must have a 'path' member")?.as_str().ok_or("Invalid 'path'")?;
        checked.push((op, o, pointer(path)?));
    }
    for (op, o, path) in checked {
        let value = || o.get("value").cloned().ok_or("The operation does not contain a 'value' member");
        let from = || -> Result<Vec<String>, String> { pointer(o.get("from").ok_or("The operation does not contain a 'from' member")?.as_str().ok_or("Invalid 'from'")?) };
        match op {
            "add" => add(doc, &path, value()?)?,
            "remove" => remove(doc, &path)?,
            "replace" => {
                let v = value()?;
                if let Some(last) = path.last() {
                    match parent(doc, &path)? {
                        Json::Arr(a) => {
                            if last == "-" || index(last)? >= a.len() {
                                return Err("can't replace outside of list".into());
                            }
                            a[index(last)?] = v;
                        }
                        Json::Obj(e) => e.iter_mut().find(|(k, _)| k == last).ok_or_else(|| format!("can't replace a non-existent object '{last}'"))?.1 = v,
                        _ => return Err(format!("unable to fully resolve json pointer, part {last}")),
                    }
                }
            }
            "move" => {
                let f = from()?;
                if f != path && path.starts_with(&f) {
                    return Err("Cannot move values into their own children".into());
                }
                if f.is_empty() || f == path {
                    existing(doc, &f)?;
                    continue;
                }
                let v = existing(doc, &f)?;
                remove(doc, &f)?;
                add(doc, &path, v)?;
            }
            "copy" => {
                let v = existing(doc, &from()?)?;
                add(doc, &path, v)?;
            }
            _ => {
                let want = value();
                let got = if path.is_empty() { Ok(doc.clone()) } else { existing(doc, &path) };
                if !equal(&got?, &want?) {
                    return Err("is not equal to tested value".into());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::parse_json;

    fn run(doc: &str, patch: &str) -> Result<String, String> {
        let mut d = parse_json(doc).unwrap();
        apply(&mut d, &parse_json(patch).unwrap())?;
        Ok(format!("{d:?}"))
    }

    #[test]
    fn operations_follow_rfc_6902_as_jsonpatch_does() {
        assert!(run(r#"{"a":[1,2]}"#, r#"[{"op":"add","path":"/a/-","value":3},{"op":"add","path":"/a/0","value":0}]"#).is_ok());
        assert!(run(r#"{"a":[1]}"#, r#"[{"op":"add","path":"/a/3","value":3}]"#).is_err());
        assert!(run(r#"{"a":1}"#, r#"[{"op":"remove","path":"/b"}]"#).is_err());
        assert!(run(r#"{"a":1}"#, r#"[{"op":"replace","path":"/b","value":1}]"#).is_err());
        assert!(run(r#"{"a":1}"#, r#"[{"op":"replace","path":"","value":1}]"#).is_ok(), "root replace is discarded");
        assert!(run(r#"{"a":{"b":1}}"#, r#"[{"op":"move","from":"/a","path":"/a/c"}]"#).is_err());
        assert!(run(r#"{"a":1}"#, r#"[{"op":"move","from":"/a","path":"/b"},{"op":"copy","from":"/b","path":"/c"}]"#).is_ok());
        assert!(run(r#"{"a":1}"#, r#"[{"op":"test","path":"/a","value":1.0}]"#).is_ok());
        assert!(run(r#"{"a":true}"#, r#"[{"op":"test","path":"/a","value":1}]"#).is_err());
        assert!(run(r#"{"a":1}"#, r#"[{"op":"nope","path":"/a"}]"#).is_err());
        assert!(run(r#"{"a":1}"#, r#"{"op":"remove","path":"/a"}"#).is_err());
        assert!(run(r#"{"a/b":1,"c~d":2}"#, r#"[{"op":"remove","path":"/a~1b"},{"op":"remove","path":"/c~0d"}]"#).is_ok());
    }
}
