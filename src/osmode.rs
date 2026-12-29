//! cfn-lint's output depends on the operating system it runs on, in two places cfnrs reproduces:
//!
//! * the order of the `E0002` lines ("Unknown exception while processing rule X"): matches tie on file, line and rule
//!   in `matches.sort`, so they print in the order the rules ran, which is the order `load_plugins` found them with
//!   an unsorted `os.walk`. On Windows (NTFS) that is the upper-cased name order; on Linux the directory order of the
//!   filesystem (ext4 hashes names with a per-filesystem seed, so it can differ between machines: the order kept here
//!   is the one of cfn-lint 1.63.0 installed by pip on the reference Linux machine). The three rules with
//!   `match_resource_properties` (E3039, E3026, E3050, E3733) run in a second pass after every other rule.
//! * line ends: Python writes `\r\n` for `\n` to a text stream on Windows (stdout and `--output-file`).
//!
//! On macOS (APFS, the default case-insensitive volume) a directory lists its names in B-tree key order: the 22 low
//! bits of a raw CRC-32C (seed `0xFFFFFFFF`, no final complement) of the NFD, case-folded name in UTF-32, then the
//! name (`apfs_init_drec_key` and `apfs_keycmp` of linux-apfs-rw). [`MACOS`] is that walk of cfn-lint 1.63.0's rules,
//! made by the same generator that gives [`WINDOWS`] back exactly with NTFS's upper-cased order; it has not been
//! checked against a real Mac yet.
//!
//! `--cfn-lint-os linux|windows|macos` picks one; the default is the system cfnrs runs on.
use crate::rules::Finding;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

static OS: AtomicU8 = AtomicU8::new(if cfg!(windows) { 1 } else if cfg!(target_os = "macos") { 2 } else { 0 });

static KEEP_GOING: AtomicBool = AtomicBool::new(false);
static SKIPPED: AtomicBool = AtomicBool::new(false);

/// `--keep-going` (cfnrs only, off by default): a template that stops cfn-lint's whole run is skipped instead, with an
/// error line, and the others are reported (cfn-lint stops and prints nothing: one bad file among 2,000 hides every
/// finding). That is a template whose own `Metadata: cfn-lint: config` names a region cfn-lint does not know (cfn-lint
/// exits 32), or one cfn-lint dies on with a Python error (exit 1). The exit code then also carries 32.
pub fn keep_going() -> bool {
    KEEP_GOING.load(Ordering::Relaxed)
}

pub fn skipped(set: bool) -> bool {
    if set {
        SKIPPED.store(true, Ordering::Relaxed);
    }
    SKIPPED.load(Ordering::Relaxed)
}

static FATAL: AtomicBool = AtomicBool::new(false);

/// cfn-lint died with a Python error on a template (see `cli::graph_raises`): the run prints nothing and exits 1.
pub fn fatal(set: bool) -> bool {
    if set {
        FATAL.store(true, Ordering::Relaxed);
    }
    FATAL.load(Ordering::Relaxed)
}

/// Take `--keep-going` out of the arguments (not past `--`).
pub fn take_keep_going(argv: &mut Vec<String>) {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    if let Some(i) = argv[..end].iter().position(|a| a == "--keep-going") {
        argv.remove(i);
        KEEP_GOING.store(true, Ordering::Relaxed);
        take_keep_going(argv);
    }
}

pub fn windows() -> bool {
    OS.load(Ordering::Relaxed) == 1
}

/// The order cfn-lint loads its rules in on the chosen system.
fn order() -> &'static [&'static str] {
    match OS.load(Ordering::Relaxed) {
        1 => &WINDOWS,
        2 => &MACOS,
        _ => &LINUX,
    }
}

/// Whether E1001 (whose walk holds E3724's `Globals` keyword) loads after E3724 itself: then E3724's own `match`
/// lines come first (Linux, macOS; not Windows).
pub fn e1001_after_e3724() -> bool {
    let o = order();
    o.iter().position(|r| *r == "E1001") > o.iter().position(|r| *r == "E3724")
}

/// Take `--cfn-lint-os linux|windows|macos` (or `=`) out of the arguments (not past `--`); the last one wins.
pub fn take_flag(argv: &mut Vec<String>) -> Result<(), String> {
    const FLAG: &str = "--cfn-lint-os";
    // `CFNRS_CFN_LINT_OS=linux|windows|macos` sets the same default for every run (the flag still wins): the test suite
    // compares with outputs cfn-lint printed on Linux, so CI runs it with `linux` on every system
    if let Ok(v) = std::env::var("CFNRS_CFN_LINT_OS") {
        match v.as_str() {
            "linux" => OS.store(0, Ordering::Relaxed),
            "windows" => OS.store(1, Ordering::Relaxed),
            "macos" => OS.store(2, Ordering::Relaxed),
            _ => return Err(format!("CFNRS_CFN_LINT_OS: invalid choice: '{v}' (choose from 'linux', 'windows', 'macos')")),
        }
    }
    let mut i = 0;
    while i < argv.len() && argv[i] != "--" {
        let value = if argv[i] == FLAG {
            let v = argv.get(i + 1).cloned().ok_or(format!("argument {FLAG}: expected one argument"))?;
            argv.drain(i..i + 2);
            v
        } else if let Some(v) = argv[i].strip_prefix("--cfn-lint-os=") {
            let v = v.to_string();
            argv.remove(i);
            v
        } else {
            i += 1;
            continue;
        };
        let os = match value.as_str() {
            "linux" => 0,
            "windows" => 1,
            "macos" => 2,
            _ => return Err(format!("argument {FLAG}: invalid choice: '{value}' (choose from 'linux', 'windows', 'macos')")),
        };
        OS.store(os, Ordering::Relaxed);
    }
    Ok(())
}

/// The text as Python writes it to a text stream on the chosen system.
pub fn text(s: &str) -> std::borrow::Cow<'_, str> {
    // every `\n` becomes `\r\n`, even one that already follows a `\r` (`TextIOWrapper`, newline=None)
    if windows() && s.contains('\n') { s.replace('\n', "\r\n").into() } else { s.into() }
}

/// Whether cfn-lint loads rule `a` after rule `b` on the chosen system (a `cfnLint` keyword runs its rules in that
/// order and stops at the first one that raises).
pub fn loads_after(a: &str, b: &str) -> bool {
    let order = order();
    match (order.iter().position(|r| *r == a), order.iter().position(|r| *r == b)) {
        (Some(x), Some(y)) => x > y,
        _ => false,
    }
}

/// Put the `E0002` findings (among themselves, in their own places) in the order cfn-lint ran their rules.
pub fn order_e0002(out: &mut Vec<Finding>) {
    let at: Vec<usize> = (0..out.len()).filter(|&i| out[i].rule == "E0002").collect();
    if at.len() < 2 {
        return;
    }
    let order = order();
    let key = |f: &Finding| {
        let id = f.message.strip_prefix("Unknown exception while processing rule ").and_then(|r| r.split(':').next()).unwrap_or("");
        let second = ["E3039", "E3026", "E3050", "E3733"].contains(&id);
        (usize::from(second), order.iter().position(|r| *r == id).unwrap_or(usize::MAX))
    };
    let mut all: Vec<Option<Finding>> = out.drain(..).map(Some).collect();
    let mut items: Vec<Finding> = at.iter().filter_map(|&i| all[i].take()).collect();
    items.sort_by_key(|f| key(f));
    for (i, f) in at.into_iter().zip(items) {
        all[i] = Some(f);
    }
    out.extend(all.into_iter().flatten());
}

const LINUX: [&str; 333] = [
    "E4002", "W4005", "I4010", "W4012", "W4011", "E4001", "W4001", "E8006", "E8005", "E8001", "E8007", "E8002",
    "W8003", "W8001", "E8004", "E8003", "E1005", "E0200", "W1011", "E2001", "W3034", "E2002", "E2015", "I2010",
    "W2002", "W2001", "E2010", "I2003", "W2010", "W2030", "I2011", "E2003", "W2031", "E2011", "E1003", "I1002",
    "E1002", "I1003", "E1004", "W6001", "E6001", "E6003", "E6005", "E6011", "E6101", "I6010", "E6103", "E6102",
    "E6010", "I6011", "E6002", "E1159", "E1158", "E1152", "E1165", "E1164", "E1160", "E1161", "E1151", "E1155",
    "E1154", "E1103", "E1162", "E1156", "E1153", "E1157", "E1150", "E1700", "E1702", "E1701", "E0002", "E0000",
    "E0003", "E0001", "E3055", "E3007", "W3697", "E3710", "E5001", "E3001", "W3001", "E3019", "E3004", "E3015",
    "E3006", "E3724", "I3011", "I3100", "E3028", "W3696", "I3010", "E3038", "E3035", "E3010", "E3005", "E3066",
    "I3042", "W3005", "E3036", "I3012", "W3011", "I3013", "E3009", "E3011", "E3667", "E3043", "W3673", "E3715",
    "E3673", "E3060", "E3687", "E3628", "E3064", "E3714", "W3687", "W3698", "W3672", "E3059", "E3022", "W3671",
    "W3700", "E3732", "E3688", "E3671", "W3703", "E3674", "W3694", "E3638", "E3639", "E3039", "E3615", "E3047",
    "E3048", "E3054", "E3052", "E3713", "E3049", "E3046", "E3044", "E3042", "E3053", "E3643", "E3640", "E3642",
    "E3644", "E3501", "E3502", "E3725", "E3621", "E3503", "E3679", "E3676", "E3680", "E3684", "E3681", "E3683",
    "E3711", "E3601", "E3636", "E3670", "E3723", "W3660", "E3698", "E3699", "E3718", "E3660", "W3705", "E3708",
    "E3617", "E3704", "E3733", "E3026", "E3695", "E3647", "E3027", "E3694", "E3707", "E3025", "E3686", "W3693",
    "W3691", "E3682", "E3689", "W3689", "W3688", "W3699", "E3719", "E3690", "E3691", "W3690", "E3062", "E3720",
    "E3709", "E3692", "E3721", "E3693", "E3712", "E3056", "E3706", "E3635", "E3512", "I3510", "E3510", "E3050",
    "W2511", "E3514", "W3037", "E3530", "E3513", "W3002", "E3012", "E3034", "E3017", "W2506", "E3021", "E3024",
    "E3008", "W2501", "E3032", "E3065", "E3020", "E3014", "E3030", "E3058", "E3002", "W3010", "E3033", "E3031",
    "E3037", "E3003", "E3018", "I3037", "E3040", "E3641", "E3653", "E3620", "E3722", "E3013", "W3704", "E3057",
    "E3672", "E3697", "E3633", "E3705", "E3696", "W2531", "I2530", "E3677", "E2531", "E3634", "W3663", "W3702",
    "E3716", "E3685", "W2533", "E2533", "E3717", "E3505", "W2530", "E2530", "E2529", "E3678", "W3664", "E3663",
    "E3504", "E3051", "W3701", "W3045", "E3061", "E3045", "E3063", "E3016", "E3702", "E3700", "E3701", "E3703",
    "E3652", "E3023", "E3661", "E3029", "E3041", "E3675", "W1100", "W1101", "E7001", "E7002", "I7010", "W7001",
    "E7010", "I7002", "E1021", "W1035", "E1016", "W1028", "E1015", "E1028", "E1052", "W1030", "W1036", "E1022",
    "W1054", "W1053", "E1027", "W1034", "E1032", "E1011", "E1051", "E1040", "E1041", "W1019", "W1020", "W1031",
    "E1029", "E1018", "E1033", "I1022", "W1033", "W1032", "E1050", "W1051", "W1001", "E1020", "E1030", "E1010",
    "E1024", "E1031", "W1040", "E1017", "E1019", "E0100", "E2900", "E1101", "E1001",
];

const WINDOWS: [&str; 333] = [
    "W1101", "W1100", "E8004", "E8007", "E8001", "E8003", "W8003", "E8002", "E8005", "E8006", "W8001", "E0100",
    "E2900", "E0003", "E0000", "E0002", "E0001", "E1159", "E1103", "E1156", "E1165", "E1152", "E1164", "E1157",
    "E1162", "E1160", "E1155", "E1161", "E1150", "E1153", "E1158", "E1154", "E1151", "E1021", "E1024", "E1050",
    "W1051", "E1051", "E1027", "W1053", "E1052", "E1011", "W1034", "E1032", "E1010", "E1040", "E1015", "W1036",
    "E1033", "E1028", "W1028", "E1016", "E1022", "W1032", "E1030", "W1054", "E1020", "E1041", "W1030", "W1001",
    "E1017", "W1035", "E1018", "W1033", "E1019", "E1029", "I1022", "W1019", "W1031", "W1020", "E1031", "W1040",
    "E1101", "E1001", "I7002", "I7010", "E7001", "E7002", "E7010", "W7001", "W4005", "E4002", "I4010", "W4011",
    "W4012", "E4001", "W4001", "I6011", "I6010", "E6005", "E6001", "E6102", "E6103", "W6001", "E6011", "E6010",
    "E6002", "E6003", "E6101", "I2003", "I2011", "I2010", "E2001", "E2015", "W1011", "W2030", "E2010", "W2010",
    "W3034", "E2003", "E2011", "E2002", "W2002", "W2001", "W2031", "E0200", "I3012", "I3010", "W3011", "E3009",
    "E3004", "E3015", "E3001", "W3001", "E3055", "E3035", "E3005", "W3005", "E3724", "I3042", "E3710", "W3697",
    "W3696", "E3010", "E3028", "E5001", "I3100", "E3019", "E3011", "E3006", "I3013", "E3038", "E3066", "E3007",
    "E3036", "I3011", "E3670", "E3718", "E3699", "E3708", "W3660", "E3660", "E3698", "W3705", "E3723", "E3621",
    "E3056", "E3706", "E3712", "E3504", "E3503", "E3043", "E3013", "W3704", "E3722", "E3057", "E3615", "E3636",
    "E3703", "E3702", "E3701", "E3700", "E3672", "E3620", "E3039", "E3638", "E3639", "E3047", "E3044", "E3046",
    "E3049", "E3054", "E3713", "E3052", "E3053", "E3042", "E3048", "E3715", "E3671", "W3673", "W3671", "W3672",
    "W3700", "E3673", "E3628", "E3714", "E3732", "E3674", "E3022", "E3688", "W3687", "E3687", "W3698", "E3064",
    "E3059", "E3060", "W3703", "E3647", "E3695", "E3026", "E3733", "E3704", "E3676", "E3711", "E3680", "E3684",
    "E3683", "E3681", "E3652", "E3679", "E3675", "E3027", "E3725", "E3641", "E3063", "E3510", "W3037", "W2511",
    "E3050", "E3513", "E3512", "E3514", "I3510", "E3530", "E2531", "W2531", "E2533", "E2529", "E3634", "E3633",
    "E3705", "E3505", "E3717", "E3663", "E3697", "E3716", "E3696", "E3685", "E3677", "E3678", "W3702", "W3664",
    "W3663", "W2530", "I2530", "E2530", "W2533", "E3617", "E3635", "E3653", "E3017", "E3032", "W3010", "E3020",
    "E3021", "E3030", "W2506", "E3065", "E3034", "E3018", "W2501", "E3031", "E3008", "E3002", "W3002", "E3040",
    "E3003", "E3058", "E3014", "E3033", "E3024", "E3012", "E3037", "I3037", "E3693", "W3693", "E3690", "W3690",
    "E3694", "E3689", "E3692", "E3686", "W3688", "W3689", "E3682", "E3719", "E3707", "E3709", "E3025", "E3062",
    "E3691", "W3691", "E3720", "E3721", "W3699", "E3667", "E3661", "E3023", "E3029", "E3041", "W3045", "E3045",
    "E3061", "E3644", "E3642", "E3640", "E3643", "W3694", "E3502", "E3501", "E3051", "W3701", "E3601", "E3016",
    "E1701", "E1700", "E1702", "I1003", "I1002", "E1004", "E1003", "E1002", "E1005",
];

const MACOS: [&str; 333] = [
    "E1151", "E1150", "E1165", "E1156", "E1152", "E1161", "E1164", "E1103", "E1155", "E1158", "E1154", "E1160",
    "E1159", "E1153", "E1162", "E1157", "I3042", "E3001", "W3001", "E3036", "I3010", "E3028", "I3013", "E3005",
    "E3724", "I3011", "E3066", "W3005", "W3696", "W3697", "I3012", "E3011", "E3015", "E3710", "E3019", "E3038",
    "E3010", "E3055", "E3035", "E5001", "E3004", "W3011", "E3007", "I3100", "E3009", "E3006", "E3636", "E3051",
    "W3701", "E3677", "W2533", "W3702", "W3663", "E3717", "E2529", "E3505", "I2530", "E2531", "E3696", "E3705",
    "W2530", "E2533", "E3663", "E3634", "W3664", "E3697", "E2530", "E3716", "E3685", "W2531", "E3678", "E3633",
    "E3615", "W3045", "E3045", "E3061", "E3675", "E3670", "W3694", "E3722", "E3057", "W3704", "E3013", "E3653",
    "E3635", "E3638", "E3039", "E3639", "E3044", "E3052", "E3053", "E3713", "E3049", "E3048", "E3046", "E3042",
    "E3047", "E3054", "E3725", "E3700", "E3702", "E3701", "E3703", "E3684", "E3711", "E3676", "E3680", "E3683",
    "E3681", "E3679", "E3502", "E3501", "E3667", "E3641", "E3510", "E3050", "W2511", "I3510", "E3513", "E3530",
    "W3037", "E3512", "E3514", "E3020", "W3010", "I3037", "E3040", "E3033", "W2506", "E3002", "E3018", "E3034",
    "E3003", "W3002", "E3031", "E3058", "E3012", "E3032", "E3037", "E3065", "E3008", "E3021", "E3017", "E3030",
    "W2501", "E3024", "E3014", "E3617", "E3016", "E3063", "E3672", "E3620", "E3027", "E3712", "E3056", "E3706",
    "E3504", "E3043", "E3733", "E3647", "E3026", "E3695", "E3704", "E3621", "E3062", "W3689", "W3691", "E3707",
    "W3693", "E3721", "E3692", "E3686", "E3025", "E3691", "E3709", "E3720", "W3690", "W3688", "E3719", "E3690",
    "E3693", "W3699", "E3682", "E3689", "E3694", "E3601", "E3652", "E3673", "W3698", "E3064", "E3059", "E3732",
    "E3022", "E3674", "W3673", "E3714", "E3688", "E3060", "W3687", "W3700", "W3671", "W3672", "E3687", "E3715",
    "E3628", "W3703", "E3671", "E3708", "E3699", "E3718", "E3698", "W3660", "E3660", "E3723", "W3705", "E3503",
    "E3640", "E3643", "E3642", "E3644", "E3661", "E3041", "E3023", "E3029", "E1005", "E0200", "E1001", "E1101",
    "E0100", "E2900", "W1100", "W1101", "E8003", "E8002", "E8001", "W8001", "E8006", "E8005", "E8007", "W8003",
    "E8004", "E2001", "I2010", "W2010", "W2001", "W3034", "E2003", "E2002", "I2011", "E2011", "E2015", "E2010",
    "I2003", "W2031", "W2030", "W2002", "W1011", "E1700", "E1701", "E1702", "W1034", "E1052", "W1001", "W1053",
    "W1019", "E1021", "E1010", "E1030", "E1050", "W1036", "E1024", "E1051", "E1011", "E1022", "W1031", "W1051",
    "E1032", "W1020", "E1027", "W1030", "W1032", "W1054", "E1018", "E1029", "E1041", "E1020", "E1019", "W1040",
    "W1028", "W1035", "E1017", "E1015", "E1031", "E1033", "I1022", "E1040", "W1033", "E1016", "E1028", "E1004",
    "I1002", "E1002", "I1003", "E1003", "E7001", "I7010", "W7001", "I7002", "E7010", "E7002", "E0003", "E0002",
    "E0001", "E0000", "E6001", "I6010", "E6002", "E6003", "E6102", "I6011", "E6005", "E6010", "E6011", "E6103",
    "E6101", "W6001", "E4002", "W4001", "E4001", "W4011", "W4005", "I4010", "W4012",
];
