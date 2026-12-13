//! CPython 3.13's `hash(str)` and the iteration order of a `set` of strings, so that a message printing a Python set
//! (E3019 `seen.resources!r`) comes out as cfn-lint prints it under a given `PYTHONHASHSEED`.
//!
//! `hash(str)` is SipHash-1-3 over the string's internal buffer (1, 2 or 4 bytes a character, little-endian), keyed by
//! the first 16 bytes of the hash secret: zero for seed 0, else the bytes of `lcg_urandom(seed)`. The set is
//! `setobject.c`: an 8-slot table, 9 linear probes then the `perturb` walk, grown to the smallest power of two above
//! `4 * used` once `fill * 5 >= mask * 3`, old slots re-inserted in table order. cfn-lint runs with a random seed;
//! cfnrs defaults to 0 (the output of `PYTHONHASHSEED=0 cfn-lint`) and takes `--python-hash-seed N` for any other.
use std::sync::atomic::{AtomicU32, Ordering};

static SEED: AtomicU32 = AtomicU32::new(0);

pub fn set_seed(seed: u32) {
    SEED.store(seed, Ordering::Relaxed);
}

pub fn seed() -> u32 {
    SEED.load(Ordering::Relaxed)
}

/// Take `--python-hash-seed N` (or `=N`) out of the arguments: the last seed given; `Err` names a value that is not
/// 0..4294967295.
pub fn take_flag(argv: &mut Vec<String>) -> Result<Option<u32>, String> {
    let mut seed = None;
    const FLAG: &str = "--python-hash-seed";
    let mut i = 0;
    while i < argv.len() {
        let value = if argv[i] == FLAG {
            let v = argv.get(i + 1).cloned().ok_or(format!("argument {FLAG}: expected one argument"))?;
            argv.drain(i..i + 2);
            v
        } else if let Some(v) = argv[i].strip_prefix("--python-hash-seed=") {
            let v = v.to_string();
            argv.remove(i);
            v
        } else {
            i += 1;
            continue;
        };
        seed = Some(value.parse().map_err(|_| format!("argument {FLAG}: invalid value: '{value}' (0..4294967295)"))?);
    }
    Ok(seed)
}

fn sip13(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3) = (k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573);
    let round = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13) ^ *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17) ^ *v2;
        *v2 = v2.rotate_left(32);
    };
    let chunks = data.chunks_exact(8);
    let tail = chunks.remainder();
    for c in chunks {
        let m = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
        v3 ^= m;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let mut b = ((data.len() as u64) & 0xff) << 56;
    for (j, c) in tail.iter().enumerate() {
        b |= (*c as u64) << (8 * j);
    }
    v3 ^= b;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..3 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// The order `set(keys)` iterates in under the current seed, as indexes into `keys` (first occurrence of a repeated
/// key); `None` when a key is not a string (its hash is not modelled here), so callers keep their own order.
pub fn set_order(keys: &[Option<String>]) -> Option<Vec<usize>> {
    let keys: Vec<&str> = keys.iter().map(Option::as_deref).collect::<Option<Vec<_>>>()?;
    let mut set = PySet::with_seed(seed());
    for k in &keys {
        set.add(k);
    }
    Some(set.iter().filter_map(|k| keys.iter().position(|x| *x == k)).collect())
}

/// `hash(s)` under `PYTHONHASHSEED=seed`.
pub fn hash_str(s: &str, seed: u32) -> i64 {
    let widest = s.chars().map(|c| c as u32).max().unwrap_or(0);
    let data: Vec<u8> = match widest {
        0..=0xff => s.chars().map(|c| c as u8).collect(),
        0x100..=0xffff => s.chars().flat_map(|c| (c as u16).to_le_bytes()).collect(),
        _ => s.chars().flat_map(|c| (c as u32).to_le_bytes()).collect(),
    };
    if data.is_empty() {
        return 0;
    }
    let mut secret = [0u8; 16];
    if seed != 0 {
        let mut x = seed;
        for b in secret.iter_mut() {
            x = x.wrapping_mul(214013).wrapping_add(2531011);
            *b = (x >> 16) as u8;
        }
    }
    let k0 = u64::from_le_bytes(secret[..8].try_into().unwrap_or([0; 8]));
    let k1 = u64::from_le_bytes(secret[8..].try_into().unwrap_or([0; 8]));
    match sip13(k0, k1, &data) as i64 {
        -1 => -2,
        h => h,
    }
}

/// A Python `set` of strings: only what matters for its iteration order (no deletions happen in the ported code).
#[derive(Clone, Debug)]
pub struct PySet {
    table: Vec<Option<(u64, String)>>,
    used: usize,
    seed: u32,
}

impl Default for PySet {
    fn default() -> Self {
        Self::new()
    }
}

impl PySet {
    /// `set()` under the seed of this run.
    pub fn new() -> Self {
        Self::with_seed(seed())
    }

    pub fn with_seed(seed: u32) -> Self {
        PySet { table: vec![None; 8], used: 0, seed }
    }

    pub fn len(&self) -> usize {
        self.used
    }

    /// Iteration order (`list(s)`, `repr(s)`, `for x in s`).
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.table.iter().flatten().map(|(_, k)| k.as_str())
    }

    /// `repr(s)` (an empty set is `set()`).
    pub fn repr(&self) -> String {
        if self.used == 0 {
            return "set()".to_string();
        }
        format!("{{{}}}", self.iter().map(crate::load::py_repr).collect::<Vec<_>>().join(", "))
    }

    /// One probe walk of `set_add_entry` (`clean`: `set_insert_clean`, no equal key can be there). False: present.
    fn place(table: &mut [Option<(u64, String)>], h: u64, k: &str, clean: bool) -> bool {
        let mask = table.len() - 1;
        let mut perturb = h;
        let mut i = (h as usize) & mask;
        loop {
            let probes = if i + 9 <= mask { 9 } else { 0 };
            for slot in table[i..=i + probes].iter_mut() {
                match slot {
                    None => {
                        *slot = Some((h, k.to_string()));
                        return true;
                    }
                    Some((eh, ek)) if !clean && *eh == h && ek == k => return false,
                    _ => {}
                }
            }
            perturb >>= 5;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }

    /// `set_table_resize(minused)`: the smallest power of two above `minused`, old slots re-inserted in table order.
    fn resize(&mut self, minused: usize) {
        let mut size = 8;
        while size <= minused {
            size <<= 1;
        }
        let old = std::mem::replace(&mut self.table, vec![None; size]);
        for (h, k) in old.into_iter().flatten() {
            Self::place(&mut self.table, h, &k, true);
        }
    }

    fn add_hashed(&mut self, h: u64, k: &str) {
        if Self::place(&mut self.table, h, k, false) {
            self.used += 1;
            if self.used * 5 >= (self.table.len() - 1) * 3 {
                self.resize(if self.used > 50000 { self.used * 2 } else { self.used * 4 });
            }
        }
    }

    /// `s.add(k)`.
    pub fn add(&mut self, k: &str) {
        self.add_hashed(hash_str(k, self.seed) as u64, k);
    }

    /// `set_merge(self, other)`.
    fn merge(&mut self, other: &PySet) {
        if other.used == 0 {
            return;
        }
        if (self.used + other.used) * 5 >= (self.table.len() - 1) * 3 {
            self.resize((self.used + other.used) * 2);
        }
        if self.used == 0 {
            if self.table.len() == other.table.len() {
                self.table = other.table.clone();
            } else {
                for (h, k) in other.table.iter().flatten() {
                    Self::place(&mut self.table, *h, k, true);
                }
            }
            self.used = other.used;
            return;
        }
        for (h, k) in other.table.iter().flatten() {
            self.add_hashed(*h, k);
        }
    }

    /// `self.union(other)`: a copy of `self` (`set_merge` into an empty set), then `other` merged in.
    pub fn union(&self, other: &PySet) -> PySet {
        let mut out = PySet::with_seed(self.seed);
        out.merge(self);
        out.merge(other);
        out
    }
}

#[cfg(test)]
mod tests {
    //! Expected values: `PYTHONHASHSEED=<n> python3` (3.13.18) on this machine.
    use super::*;

    #[test]
    fn hash_matches_cpython() {
        let words = ["RootRole", "RootRole2", "a", "", "Bucket1", "é", "漢字", "😀x"];
        let want: [(u32, [i64; 8]); 4] = [
            (0, [6752210467954379462, -5554000567989310301, 4644417185603328019, 0, -4763874856033385951, 6047309291227476195, -6795607626837722595, -8926728262118538918]),
            (1, [-2602075879268693585, 782970367765566227, -3012895188637184397, 0, 4581501931111979991, 8133168473585362875, -2064226853654063334, 8904275969526274476]),
            (12345, [-2470403765289794015, 379439604280638311, -8961251314296359281, 0, 7744847064364023129, 6247654839523334371, -9035566506715717, -5581016787913457232]),
            (4294967295, [-8090362382830605203, -1441746922170029224, -5989683813037840249, 0, -2738415545117248724, -5741392403324874290, -6880893356418277905, 461681878319395138]),
        ];
        for (seed, hashes) in want {
            for (w, h) in words.iter().zip(hashes) {
                assert_eq!(hash_str(w, seed), h, "{w:?} seed {seed}");
            }
        }
    }

    fn order(n: usize, seed: u32) -> Vec<String> {
        let mut s = PySet::with_seed(seed);
        for i in 0..n {
            s.add(&format!("Res{i}"));
        }
        s.iter().map(|x| x.trim_start_matches("Res").to_string()).collect()
    }

    #[test]
    fn set_order_matches_cpython() {
        let nums = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
        assert_eq!(order(2, 0), nums("0 1"));
        assert_eq!(order(5, 0), nums("0 2 3 4 1"));
        assert_eq!(order(9, 0), nums("0 6 2 3 4 5 1 7 8"));
        assert_eq!(order(20, 0), nums("3 4 14 7 6 17 1 8 0 16 2 9 18 11 15 13 10 12 19 5"));
        assert_eq!(order(5, 1), nums("0 4 2 3 1"));
        assert_eq!(order(9, 1), nums("0 5 4 2 3 1 8 6 7"));
        assert_eq!(order(20, 1), nums("0 5 4 2 12 11 9 1 3 16 6 18 10 14 19 13 17 8 15 7"));
        assert_eq!(order(9, 12345), nums("0 2 6 5 3 4 7 1 8"));
        assert_eq!(order(2, 4294967295), nums("1 0"));
        assert_eq!(order(20, 4294967295), nums("5 19 1 6 17 3 9 16 15 0 13 4 10 18 2 7 8 12 14 11"));
    }

    #[test]
    fn add_twice_and_repr() {
        let mut s = PySet::with_seed(0);
        s.add("RootRole2");
        s.add("RootRole");
        s.add("RootRole2");
        assert_eq!(s.len(), 2);
        assert_eq!(PySet::with_seed(0).repr(), "set()");
        // `PYTHONHASHSEED=0 python3 -c "s=set();s.add('RootRole2');s.add('RootRole');print(s)"`
        assert_eq!(s.repr(), "{'RootRole2', 'RootRole'}");
    }

    #[test]
    fn union_matches_cpython() {
        // `a=set(['C0'..'C5']); b=set(['X','C1','Y'])`: a.union(b), set().union(a), set(['Q']).union(a)
        let of = |xs: &[&str]| {
            let mut s = PySet::with_seed(0);
            xs.iter().for_each(|x| s.add(x));
            s
        };
        let a = of(&["C0", "C1", "C2", "C3", "C4", "C5"]);
        let words = |s: &PySet| s.iter().collect::<Vec<_>>().join(" ");
        assert_eq!(words(&a.union(&of(&["X", "C1", "Y"]))), "C0 X Y C5 C2 C4 C1 C3");
        assert_eq!(words(&PySet::with_seed(0).union(&a)), "C5 C0 C2 C4 C1 C3");
        assert_eq!(words(&of(&["Q"]).union(&a)), "C5 C0 C2 C4 Q C1 C3");
    }

    #[test]
    fn flag_is_taken_out() {
        let mut argv: Vec<String> = ["-t", "a.yaml", "--python-hash-seed", "7", "--python-hash-seed=0"].iter().map(|s| s.to_string()).collect();
        assert_eq!(take_flag(&mut argv), Ok(Some(0)));
        assert_eq!(argv, ["-t", "a.yaml"]);
        assert!(take_flag(&mut vec!["--python-hash-seed".into(), "x".into()]).is_err());
    }
}
