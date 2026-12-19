# CLAUDE.md

CFN-Fast-RS is a Rust port of cfn-lint: crate `cfn-fast-rs`, binary `cfnrs`.
The one rule: its output is cfn-lint 1.64.0's output (same lines, order, exit code) on Linux, macOS and Windows.

## Start of every session, and after every compaction
1. Read `.claude/STATE.md`: what is done, what is next, what waits on the maintainer.
   The SessionStart hook prints it; if you did not see it, read it before anything else.
2. Read `.claude/DECISIONS.md` when a task touches a decision listed there.
3. This repository is the only source of truth for CFN-Fast-RS. Do not re-read other repositories or old
   logs to "remember"; if something is missing here, ask once and write it down.
4. Tell the maintainer in three lines: where we are, the next item, what waits on them. Then start the next item.

## End of every piece of work
- Update `.claude/STATE.md` in the same commit or PR: tick what is done, move the next item up, add what
  you found. A PR without its STATE.md change is not finished (the Stop hook checks this after a push).
- A new decision by the maintainer goes into `.claude/DECISIONS.md`: date, their words, what it changes.
- Before saying "done", show the command and output that prove it (test run, ledger, CI link, release page).
  "Done" means checked on the real thing, not "should work".

## Use it like a customer before showing it (maintainer, 18/12)
- Everything made here is used by us first, the way a newcomer would, before it goes to the maintainer: "Mình làm
  nhưng mà mình phải xài thì mình mới biết được tâm lý của khách hàng."
- Every release: install it fresh exactly as README says (curl of the release binary, `pip install`, `cargo install`,
  pre-commit, the GitHub Action on a test repository), run it on real broken templates, read `--help`, try `--hints`.
- `release-check.yml` does the binary part on a fresh machine of each of the five systems, from the draft's own files,
  every time release.yml makes a draft (and on "Run workflow"): sum, `--version`, a broken template with and without
  `--hints` against cfn-lint, and every fixture compared with cfn-lint there. Its verdict goes at the top of the draft's
  notes ("DO NOT PUBLISH" when red), where the maintainer presses Publish.
- Write down what confused you as a newcomer and what the output did not explain; fix it (behind an option when it
  would change cfn-lint's output) and put those notes in the report next to the numbers.

## Use every sense and tool you have, without being asked
- Image or screenshot (sent, linked, or made by a script): open it with Read at full size and zoom into small
  parts before you answer or ship it. Say what you saw.
- Video: cut frames with `ffmpeg -i in.mp4 -vf fps=1 frames/%03d.png`, Read the frames, and listen to the sound
  if there is any. Audio: transcribe it before you comment.
- Charts and pictures the repo makes (`scripts/bench_chart.py`, `scripts/terminal_svg.py`, the social preview):
  after making one, Read it and check text, numbers and layout before committing.
- CI red or a mail says "Run failed": read the failing job's log
  (`gh api repos/Ginn1512/cfn-fast-rs/actions/jobs/<id>/logs`) before guessing. A cancelled job is not a failed test.
- A claim about another tool, cfn-lint behaviour, a site or a number: run it or open the source; never answer from memory.
- Before saying something does not exist or cannot be done: search the repo, `git log`, STATE.md and DECISIONS.md.
- Skills, when they are in your list: `code-review` before every PR, `security-review` and
  `engineering:deploy-checklist` before every release, `engineering:debug` for a bug you cannot explain in one
  step, `engineering:testing-strategy` for new test areas, `simplify` after a large change.
- Hooks in `.claude/hooks/senses.py` back this up: the prompt hook names the sense to use, and the Stop hook
  will not let a turn end while a sent file is unopened, code changed after the last test run, or a new
  image was never looked at. Do not work around them; `python3 .claude/hooks/test_senses.py` tests them.

## Working with the maintainer
- Write to the maintainer in Vietnamese; keep code, commands and error messages as they are.
- Answer the maintainer's message in the LAST text of the turn, every turn. Commit status, CI waits, hook
  notices and notes from other sessions go above it in one line, or into STATE.md, never in its place.
  (Read of 07/12 to 15/12: about 25 of the maintainer's questions ended under "not committed yet, the full
  check is still running", and two ended under another session's notice.)
- A long check never holds back a commit: commit and push the work to its branch at once, and let the full
  measurement gate the merge to main, not the commit. Never wait in silence for a background run; say what it
  is, then go on with the next item.
- When the maintainer is on the phone, every step names the exact button and gives every text to paste in a
  code block. Never point to a file they cannot open; paste its content.
- Several questions in one message: answer each one, numbered, in the same reply.
- When a step needs the maintainer (publish a release, a token, an account, a public post), add it to
  "Chờ anh" in STATE.md with ready-to-paste text for every field, tell them once, and carry on with the next
  item that does not need them. Never stop and wait; never say you will do something you cannot.
- Do not worry about Claude usage limits (maintainer, 15/12: "Không lo hạn mức"). Never cut a read, a check
  or a test short to save tokens; the old 11/12 rule "saving tokens is rule number 1" no longer holds. Still give
  heavy repeated work to scripts and machines, because that is faster.
- Never stop or restart a long run (mutation batches, PC or Oracle jobs) without first checking its status.

## Hard rules
- Behaviour comes from cfn-lint's code and recorded output, never guessed. cfnrs never reports a line
  that cfn-lint does not: `extra` stays 0.
- Every number in README comes from a measurement on this tree; keep the command that produced it.
- Third-party code (cfn-lint, wheels) runs only in the isolated lab: no network, no secrets.
- New checks go under `--extra-rules` with 91xx ids.
- Do not push tags or publish releases or packages; the release workflow makes a draft and the maintainer publishes.

## Commands
    cargo build --release
    cargo test --release
    cargo clippy --release --tests -- -D warnings
    python3 scripts/ledger.py                         # must show extra: 0
    python3 scripts/compare.py target/release/cfnrs   # needs cfn-lint 1.64.0
    python3 scripts/compare.py target/release/cfnrs --json   # same in -f json: paths, ends, parents
    python3 .claude/hooks/test_senses.py              # the session hooks

Release: bump `Cargo.toml`, PR "Release x.y.z", merge, run workflow `release` with tag vX.Y.Z (draft),
maintainer clicks Publish, then bump every pinned version: README (curl, cargo install, action, pre-commit)
and `.github/workflows/action.yml`.
