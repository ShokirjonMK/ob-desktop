#!/usr/bin/env python3
"""ob-desktop post-commit: har yangi commit uchun Telegram -1004311254653 guruhiga qisqa avtomatik xabar.

Xabarda FAQAT: muallifning xavfsiz nomi (harf, raqam, bo'shliq, . _ -; 40 belgigacha), qisqa hash, o'zgargan fayllar soni.
Commit matni, email, diff va fayllar hook orqali uzatilmaydi (ularni agentlar CLAUDE.md/AGENTS.md qoidasi bo'yicha tekshirib yuboradi).

Xavfsizlik va barqarorlik:
- send.py faqat sozlamadagi chat_id == -1004311254653 bo'lsa chaqiriladi; token o'qilmaydi va chiqarilmaydi.
- Yetkazilgan hash (ok true) .git/ob-telegram-sent ga yoziladi va qayta jo'natilmaydi.
- Rebase/cherry-pick davomida jim; har qanday xato commitni buzmaydi (doim exit 0), natija .git/ob-telegram.log ga
  faqat hash, ok va message_id ko'rinishida yoziladi.
"""
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CHAT_ID = "-1004311254653"
CONFIG_DIR = Path.home() / ".config/codex-telegram/openbudget"
SEND = CONFIG_DIR / "send.py"


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()


def safe_name(name):
    name = re.sub(r"[^\w .-]", "", name, flags=re.UNICODE)
    return re.sub(r"\s+", " ", name).strip()[:40] or "noma'lum"


def chat_ok():
    try:
        c = json.loads((CONFIG_DIR / "credentials.json").read_text())
        return str(c.get("chat_id")) == CHAT_ID
    except Exception:
        return False


def log(git_dir, line):
    with open(git_dir / "ob-telegram.log", "a") as f:
        f.write(line + "\n")


def main():
    git_dir = Path(git("rev-parse", "--absolute-git-dir"))
    if any((git_dir / d).exists() for d in ("rebase-merge", "rebase-apply", "CHERRY_PICK_HEAD")):
        return
    # hook hashni argument bilan beradi (fonda ishlaganda HEAD keyingi commitga o'tgan bo'lishi mumkin)
    full = git("rev-parse", "--verify", (sys.argv[1] if len(sys.argv) > 1 else "HEAD") + "^{commit}")
    short = git("rev-parse", "--short", full)
    sent_file = git_dir / "ob-telegram-sent"
    with open(git_dir / "ob-telegram.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sent = set(sent_file.read_text().split()) if sent_file.exists() else set()
        if full in sent:
            return
        if not SEND.exists() or not chat_ok():
            log(git_dir, f"{short} skip chat_id_or_send_missing")
            return
        author = safe_name(git("log", "-1", "--format=%an", full))
        # --root: birinchi commit ham sanaladi; merge uchun birinchi ota bilan farq
        count = len([l for l in git("diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "-m", "--first-parent", full).splitlines() if l])
        text = f"ob-desktop: yangi commit {short}\nMuallif: {author}\nO'zgargan fayllar: {count}\n(avtomatik post-commit xabari)"
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as t:
            t.write(text)
        try:
            out = subprocess.run([sys.executable, str(SEND), "--text-file", t.name], capture_output=True, text=True, timeout=60).stdout
        finally:
            os.unlink(t.name)
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:
            res = {}
        log(git_dir, f"{short} ok={res.get('ok')} message_id={res.get('message_id')}")
        if res.get("ok") is True:
            with open(sent_file, "a") as f:
                f.write(full + "\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        try:
            log(Path(git("rev-parse", "--absolute-git-dir")), f"error {type(e).__name__}")
        except Exception:
            pass
    sys.exit(0)
