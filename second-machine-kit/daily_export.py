#!/usr/bin/env python3
"""Export the current day's WeChat chats into one private ZIP (portable).

Same job as the first machine's daily export, but parameterized: it takes the
Reader `--config` and an output `--base` directory, so it is not tied to one
machine. Reads the local WeChat databases with already-verified key material
(no process-memory scan), exports every chat active today to Markdown, and
packs them into <base>/archives/wechat-YYYYMMDD.zip under a private,
owner-only folder. Official Accounts (gh_) and folder placeholders are skipped.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import zipfile

KIT = pathlib.Path(__file__).resolve().parent
REPO = KIT.parent
READER = REPO / "projects" / "rion-wechat-reader" / "rion_wechat_reader.py"

PER_CHAT_LIMIT = 20000
SKIP_USERNAME = re.compile(r"^gh_|placeholder|sessionholder", re.I)

sys.path.insert(0, str(READER.parent))
import rion_wechat_reader as reader  # noqa: E402


def run_reader(config: str, args: list[str]) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, str(READER), "--config", config, *args],
                          capture_output=True, text=True, encoding="utf-8", env=env, check=False)


def epoch(session: dict) -> float:
    value = session.get("last_timestamp") or session.get("sort_timestamp") or 0
    try:
        value = float(value)
    except (TypeError, ValueError):
        return 0.0
    return value / 1000 if value > 1e12 else value


def safe_name(display: str | None, username: str) -> str:
    name = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", (display or username or "chat").strip()).strip("._ ") or "chat"
    tag = re.sub(r'[\\/:*?"<>|@\r\n\t.]+', "_", username)[:24]
    return f"{name[:60]}-{tag}"


def private_dir(path: pathlib.Path, log) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if not reader.windows_private_acl(path, initialize=True):
        log(f"WARN could not confirm private ACL on {path}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Daily WeChat export -> one private ZIP.")
    ap.add_argument("--config", required=True, help="Reader config.json produced by acquire_keys.py")
    ap.add_argument("--base", required=True, type=pathlib.Path, help="Output base dir (archives/ + work/ go here)")
    args = ap.parse_args()

    base = args.base.expanduser().resolve()
    work, archives = base / "work", base / "archives"
    log_path = base / "export.log"

    def log(msg: str) -> None:
        line = f"{datetime.datetime.now().isoformat(timespec='seconds')}  {msg}"
        print(line)
        try:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    for d in (base, archives, work):
        private_dir(d, log)

    now = datetime.datetime.now()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    after, before, daystr = day_start.isoformat(), now.isoformat(), now.strftime("%Y%m%d")

    result = run_reader(args.config, ["sessions", "--limit", "500"])
    if result.returncode != 0:
        log(f"FATAL sessions failed rc={result.returncode}: {result.stderr.strip()[:300]}")
        return 2
    try:
        sessions = json.loads(result.stdout)["data"]["sessions"]
    except (ValueError, KeyError) as exc:
        log(f"FATAL cannot parse sessions: {exc}")
        return 2

    targets = [s for s in sessions if epoch(s) >= day_start.timestamp()
               and not SKIP_USERNAME.search(s.get("username", ""))]
    log(f"day={daystr} active_today={len(targets)} (of {len(sessions)} sessions)")

    day_dir = work / daystr
    shutil.rmtree(day_dir, ignore_errors=True)
    private_dir(day_dir, log)

    exported, empty, failed = [], [], []
    index = [f"# WeChat 导出 {now:%Y-%m-%d}", "", f"运行时间: {now:%Y-%m-%d %H:%M:%S}",
             f"范围: {after} ~ {before}", ""]

    for session in targets:
        username = session["username"]
        display = session.get("display_name") or username
        path = day_dir / (safe_name(display, username) + ".md")
        res = run_reader(args.config, ["export", username, "--format", "markdown", "--after", after,
                                       "--before", before, "--limit", str(PER_CHAT_LIMIT),
                                       "--path", str(path), "--force"])
        count = None
        if res.returncode == 0:
            try:
                count = json.loads(res.stdout)["data"].get("message_count")
            except (ValueError, KeyError):
                count = None
        if res.returncode != 0 or not path.exists():
            reason = (res.stdout or res.stderr or "").strip()[:160]
            failed.append((display, reason))
            log(f"  FAIL  {display}  {reason}")
            continue
        if count == 0:
            empty.append(display)
            path.unlink(missing_ok=True)
            continue
        exported.append(display)
        index.append(f"- {display} — {count} 条 — `{path.name}`")

    if not exported:
        index.append("\n(今天没有可导出的聊天消息)")
    (day_dir / "000-index.md").write_text("\n".join(index) + "\n", encoding="utf-8")

    zip_path = archives / f"wechat-{daystr}.zip"
    tmp_zip = zip_path.with_suffix(".zip.tmp")
    with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for entry in sorted(os.listdir(day_dir)):
            zf.write(day_dir / entry, entry)
    os.replace(tmp_zip, zip_path)
    try:
        os.chmod(zip_path, 0o600)
    except OSError:
        pass

    shutil.rmtree(day_dir, ignore_errors=True)
    log(f"DONE archive={zip_path} exported={len(exported)} empty={len(empty)} failed={len(failed)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
