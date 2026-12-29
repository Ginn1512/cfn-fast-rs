//! cfnrs: a fast CloudFormation template linter. Rule ids, messages, positions and the command line follow cfn-lint.
mod cli;
mod conditions;
mod custom_rules;
mod dot;
mod fn_schema;
mod osmode;
mod rules_extra;
mod hints;
mod gather;
mod format;
mod formats;
mod graph;
mod jsonpatch;
mod json_error;
mod libyaml;
mod load;
mod lzma;
mod providers;
mod pyre;
mod rules;
mod rules_fn;
mod rules_graph;
mod rules_bulk;
mod rules_bulk2;
mod rules_keyword;
mod rules_fnval;
mod resolve;
mod rules_misc;
mod rules_raise;
mod rules_solo;
mod rules_nested;
mod rules_params;
mod rules_policy;
mod rules_res2;
mod pyhash;
mod rules_e3019;
mod rules_e3601;
mod rules_i2003;
mod rules_resources;
mod rules_schema;
mod rules_76;
mod rules_r16;
mod rules_sections;
mod schema;
mod transform;

use std::process::ExitCode;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// mimalloc commits each arena up front on Linux and keeps the pages for the whole run: the static release peaked at
// 92.7 MB on the 316 AWS samples against 32.6 MB for the glibc build. Committing on demand brings it back near the glibc
// build at about the same speed. mimalloc is linked in already; its `mi_option_arena_eager_commit` is 4 in both the v2
// and v3 headers of libmimalloc-sys 0.1.49 (which names no constant for it); tests/allocator.rs stops a lock-file update
// to another libmimalloc-sys until the number is checked again
#[cfg(target_env = "musl")]
const MI_OPTION_ARENA_EAGER_COMMIT: std::ffi::c_int = 4;

#[cfg(target_env = "musl")]
unsafe extern "C" {
    fn mi_option_set(option: std::ffi::c_int, value: std::ffi::c_long);
}

fn main() -> ExitCode {
    // a value set here wins over the environment, so leave MIMALLOC_ARENA_EAGER_COMMIT to whoever sets it
    #[cfg(target_env = "musl")]
    if std::env::var_os("MIMALLOC_ARENA_EAGER_COMMIT").is_none() {
        // SAFETY: mi_option_set only stores a value in mimalloc's option table, and only the main thread exists yet
        unsafe { mi_option_set(MI_OPTION_ARENA_EAGER_COMMIT, 0) };
    }
    // the schema walk recurses deeply on nested templates: the main thread's stack is 8 MB on Linux but 1 MB on Windows
    // (a stack overflow there, 0xC00000FD, on tests/nesting/n5-s3-ifs-243.yaml): run on a thread with the same 8 MB
    // as the workers everywhere
    match std::thread::Builder::new().stack_size(8 << 20).spawn(run) {
        Ok(t) => t.join().unwrap_or(ExitCode::from(101)),
        Err(_) => run(),
    }
}

fn run() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    // `--python-hash-seed N`: the PYTHONHASHSEED whose set order the messages follow (E3019); default 0
    match pyhash::take_flag(&mut argv) {
        Ok(seed) => pyhash::set_seed(seed.unwrap_or(0)),
        Err(e) => {
            eprintln!("cfn-lint: error: {e}");
            return ExitCode::from(2);
        }
    }
    // `--cfn-lint-os linux|windows|macos`: print as cfn-lint does on that system (default: the one cfnrs runs on)
    osmode::take_keep_going(&mut argv);
    rules_extra::take_flag(&mut argv);
    hints::take_flag(&mut argv);
    if let Err(e) = osmode::take_flag(&mut argv) {
        eprintln!("cfn-lint: error: {e}");
        return ExitCode::from(2);
    }
    if argv.first().is_some_and(|a| a == "--implemented") {
        println!("{}", rules::IMPLEMENTED.join("\n"));
        println!("{}", rules_keyword::PROVEN.join("\n"));
        println!("{}", rules_keyword::on().join("\n"));
        println!("{}", rules_misc::PROVEN.join("\n"));
        println!("{}", rules_nested::PROVEN.join("\n"));
        println!("{}", rules_sections::PROVEN.join("\n"));
        println!("{}", [rules_policy::PROVEN, rules_res2::PROVEN].concat().join("\n"));
        println!("{}", rules_fnval::PROVEN.join("\n"));
        println!("{}", rules_e3019::PROVEN.join("\n"));
        println!("{}", rules_e3601::PROVEN.join("\n"));
        for r in rules_i2003::PROVEN {
            println!("{r}");
        }
        println!("{}", rules_76::PROVEN.join("\n"));
        let (on, off) = rules_bulk::ids();
        println!("{}", on.join("\n"));
        if rules::unproven() {
            println!("{}", rules::UNPROVEN.join("\n"));
            println!("{}", rules_misc::UNPROVEN.join("\n"));
            println!("{}", rules_nested::UNPROVEN.join("\n"));
            println!("{}", off.join("\n"));
        }
        return ExitCode::SUCCESS;
    }
    let code = cli::run(&argv);
    if std::env::var_os("CFNRS_PEAK_RSS").is_some() {
        // Benchmark aid (Linux): the process's own peak memory, read from the kernel, on stderr.
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        eprintln!("{}", status.lines().find(|l| l.starts_with("VmHWM")).unwrap_or("VmHWM: unknown"));
    }
    ExitCode::from(code as u8)
}
