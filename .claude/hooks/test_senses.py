#!/usr/bin/env python3
"""Run: python3 .claude/hooks/test_senses.py"""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import senses


def turn(user, calls):
    rows = [{"type": "user", "message": {"role": "user", "content": "old"}},
            {"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": user}]}}]
    for name, inp in calls:
        rows.append({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "name": name, "input": inp}]}})
        rows.append({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "content": "ok"}]}})
    f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
    f.write("\n".join(json.dumps(r) for r in rows))
    f.close()
    return f.name


def reasons(user, calls, git=lambda: []):
    return senses.stop_reasons(*senses.load_turn(turn(user, calls)), git=git)


assert reasons("xem ảnh này /tmp/a/shot.png nhé", []), "unopened image must block"
assert not reasons("xem /tmp/a/shot.png", [("Read", {"file_path": "/tmp/a/shot.png"})])
assert not reasons("xem clip.mp4", [("Bash", {"command": "ffmpeg -i clip.mp4 -vf fps=1 f/%03d.png"}), ("Read", {"file_path": "f/001.png"})])
assert reasons("sửa lỗi", [("Edit", {"file_path": "src/main.rs"})]), "code edit without test must block"
assert not reasons("sửa lỗi", [("Edit", {"file_path": "src/main.rs"}), ("Bash", {"command": "cargo test --release"})])
assert reasons("sửa", [("Bash", {"command": "cargo test"}), ("Edit", {"file_path": "src/x.rs"})]), "edit after test must block"
assert not reasons("sửa README", [("Edit", {"file_path": "README.md"})])
assert reasons("vẽ", [("Bash", {"command": "python3 scripts/bench_chart.py -o docs/bench.svg"})])
assert not reasons("vẽ", [("Bash", {"command": "python3 scripts/bench_chart.py -o docs/bench.svg"}), ("Read", {"file_path": "docs/bench.svg"})])
assert reasons("đẩy", [("Bash", {"command": "git push -u origin x"})], git=lambda: ["src/a.rs"])
assert not reasons("đẩy", [("Bash", {"command": "git push -u origin x"})], git=lambda: [".claude/STATE.md"])
assert senses.prompt_hints("anh gửi ảnh chụp màn hình nè")
assert senses.prompt_hints("CI failed rồi")
assert senses.prompt_hints("tới đâu rồi bro")
assert not senses.prompt_hints("thêm cờ --baseline")

here = os.path.dirname(os.path.abspath(__file__))
p = subprocess.run([sys.executable, os.path.join(here, "senses.py"), "stop"], input=json.dumps(
    {"transcript_path": turn("xem a.png", []), "stop_hook_active": False}), capture_output=True, text=True)
assert json.loads(p.stdout)["decision"] == "block"
p = subprocess.run([sys.executable, os.path.join(here, "senses.py"), "stop"], input=json.dumps(
    {"transcript_path": turn("xem a.png", []), "stop_hook_active": True}), capture_output=True, text=True)
assert p.stdout.strip() == "" and p.returncode == 0
p = subprocess.run([sys.executable, os.path.join(here, "senses.py"), "stop"], input="not json", capture_output=True, text=True)
assert p.returncode == 0
print("senses hooks: all checks pass")
