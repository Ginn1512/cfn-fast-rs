#!/usr/bin/env python3
"""Hooks that make Claude use what it has, instead of being told each time.

prompt: when the maintainer's message points at an image, video, audio file, CI result or progress question,
        add one short line saying which sense or check to use first (nothing on other messages).
stop:   refuse to end the turn while one of these is true for this turn:
        - the message named a media file or link that no tool opened;
        - code changed after the last `cargo test` / `cargo build`;
        - an image or chart was made and nobody looked at it;
        - a branch was pushed without a change to .claude/STATE.md.
Any error lets the turn end: a hook must never lock the session.
Test: python3 .claude/hooks/test_senses.py
"""
import json
import os
import re
import subprocess
import sys

MEDIA_EXT = r"png|jpe?g|gif|webp|bmp|svg|mp4|mov|mkv|webm|avi|mp3|wav|m4a|ogg|flac|opus"
MEDIA_REF = re.compile(r"(?:https?://\S+?|[\w./~\\-]+)\.(?:" + MEDIA_EXT + r")\b", re.I)
VIDEO_LINK = re.compile(r"https?://(?:www\.)?(?:youtube\.com|youtu\.be|drive\.google\.com|loom\.com)/\S+", re.I)
WORDS = {
    "image": re.compile(r"\b(ảnh|hình|screenshot|chụp màn hình|image|picture)\b", re.I),
    "video": re.compile(r"\b(video|clip)\b", re.I),
    "audio": re.compile(r"\b(nghe|ghi âm|audio|giọng|voice)\b", re.I),
    "ci": re.compile(r"\b(ci|workflow|github actions|failed|run failed)\b", re.I),
    "progress": re.compile(r"(xong chưa|tới đâu|đến đâu|tiến độ|status|trạng thái|còn gì|bỏ sót)", re.I),
}
CODE = re.compile(r"(^|/)(src|tests)/|(^|/)Cargo\.(toml|lock)$")
IMAGE_FILE = re.compile(r"\.(png|jpe?g|gif|webp|svg)$", re.I)


def emit(obj):
    print(json.dumps(obj, ensure_ascii=False))


def prompt_hints(text):
    hints = []
    if MEDIA_REF.search(text) or VIDEO_LINK.search(text) or WORDS["image"].search(text):
        hints.append("Tin có ảnh, video hoặc tệp media: MỞ nó trước khi trả lời. Ảnh: Read ở cỡ thật, phóng to chỗ nhỏ. "
                     "Video: ffmpeg tách khung (fps=1) rồi Read từng khung, kèm nghe tiếng nếu có. "
                     "Âm thanh: chép lời rồi mới nhận xét. Nói rõ đã xem hoặc nghe gì.")
    elif WORDS["video"].search(text) or WORDS["audio"].search(text):
        hints.append("Tin nhắc tới video hoặc âm thanh: nếu có tệp thì xem khung và nghe trước khi trả lời.")
    if WORDS["ci"].search(text):
        hints.append("Nói về CI: đọc log của job thật (gh api .../actions/jobs/<id>/logs) trước khi kết luận.")
    if WORDS["progress"].search(text):
        hints.append("Hỏi tiến độ: đọc .claude/STATE.md rồi kiểm nguồn thật (git log, gh api, release) trước khi trả lời.")
    return "\n".join(hints)


def load_turn(path):
    """Tool calls made after the maintainer's last real message, and that message's text."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    start, text = 0, ""
    for i, r in enumerate(rows):
        msg = r.get("message") or {}
        if r.get("type") != "user" or msg.get("role") != "user":
            continue
        content = msg.get("content")
        if isinstance(content, str):
            start, text = i, content
        elif isinstance(content, list) and any(c.get("type") == "text" for c in content if isinstance(c, dict)) \
                and not any(c.get("type") == "tool_result" for c in content if isinstance(c, dict)):
            start, text = i, " ".join(c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text")
    calls = []
    for r in rows[start + 1:]:
        msg = r.get("message") or {}
        if msg.get("role") != "assistant" or not isinstance(msg.get("content"), list):
            continue
        for c in msg["content"]:
            if isinstance(c, dict) and c.get("type") == "tool_use":
                calls.append((c.get("name", ""), c.get("input") or {}))
    return text, calls


def stop_reasons(text, calls, git=None):
    reasons = []
    blob = [json.dumps(i, ensure_ascii=False) for _, i in calls]
    for ref in sorted({m.group(0) for m in MEDIA_REF.finditer(text)}):
        name = re.split(r"[/\\]", ref.rstrip("/"))[-1]
        if not any(name in b for b in blob):
            reasons.append(f"Anh gửi {name} nhưng chưa có công cụ nào mở nó. Xem hoặc nghe nó rồi mới trả lời.")
    last_edit = max((k for k, (n, i) in enumerate(calls)
                     if n in ("Edit", "Write", "MultiEdit") and CODE.search(str(i.get("file_path", "")).replace("\\", "/"))),
                    default=-1)
    if last_edit >= 0 and not any(n == "Bash" and re.search(r"cargo (test|build|clippy)", str(i.get("command", "")))
                                  for n, i in calls[last_edit + 1:]):
        reasons.append("Code đã sửa sau lần chạy test cuối. Chạy cargo test --release và cargo clippy rồi mới dừng.")
    made = max((k for k, (n, i) in enumerate(calls)
                if (n in ("Write", "Edit") and IMAGE_FILE.search(str(i.get("file_path", ""))))
                or (n == "Bash" and re.search(r"bench_chart|terminal_svg|social|rsvg|(-o|>)\s*\S+\.(png|svg)\b", str(i.get("command", ""))))),
               default=-1)
    if made >= 0 and not any(n == "Read" and IMAGE_FILE.search(str(i.get("file_path", ""))) for n, i in calls[made + 1:]):
        reasons.append("Có ảnh hoặc biểu đồ vừa tạo mà chưa ai nhìn. Read nó ở cỡ thật và tự soát trước khi báo.")
    if any(n == "Bash" and "git push" in str(i.get("command", "")) for n, i in calls):
        changed = (git or changed_on_branch)()
        if changed is not None and ".claude/STATE.md" not in changed:
            reasons.append("Nhánh vừa đẩy chưa sửa .claude/STATE.md. Cập nhật trạng thái trong cùng PR.")
    return reasons


def changed_on_branch():
    try:
        branch = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, timeout=10).stdout.strip()
        if branch in ("main", "HEAD", ""):
            return None
        out = subprocess.run(["git", "diff", "--name-only", "origin/main...HEAD"], capture_output=True, text=True, timeout=10)
        return out.stdout.split() if out.returncode == 0 else None
    except Exception:
        return None


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0
    try:
        if mode == "prompt":
            hint = prompt_hints(str(data.get("prompt", "")))
            if hint:
                emit({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": hint}})
        elif mode == "stop" and not data.get("stop_hook_active"):
            path = data.get("transcript_path") or ""
            if path and os.path.isfile(path):
                reasons = stop_reasons(*load_turn(path))
                if reasons:
                    emit({"decision": "block", "reason": "\n".join(reasons)})
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
