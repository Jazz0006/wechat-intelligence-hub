#!/usr/bin/env python3
"""Acquire this machine's WeChat SQLCipher keys and write a Reader config.

Portable version of the 2026-10-30 Config.Cipher experiment, generalized so it
can run on a *second* Windows machine without being pinned to one exact DLL
build. It binds one same-user WeChat process, performs a bounded read-only
memory scan using the reviewed MIT wcdb-key-tool Config.Cipher routine, and
only accepts a candidate key that passes this project's independent page-header
HMAC check. On success it writes, into a private owner-only output directory:

  material.json    schema-2 salt->key material (private)
  reader-keys.json normalized keys file the Reader consumes
  config.json      a ready-to-use Reader config (via `setup` auto-discovery)
  identity.json    the bound process's DLL version/hash, for your records

It never writes to the WeChat process, never injects, never restarts WeChat,
never elevates, and verifies the bound process is unchanged after the scan.

Usage (PowerShell), with WeChat logged in and the target chat synced:

  # 1. find the main WeChat process (largest one):
  Get-Process Weixin,WeChat | Sort-Object WorkingSet64 -Desc | Select -First 1 Id
  # 2. run (pick that Id, and YOUR account's db_storage directory):
  python acquire_keys.py --pid <PID> `
    --database-root "D:/.../xwechat_files/<account>/db_storage" `
    --out "C:/Users/<you>/WeChatDailyExport/config-cipher"

If it prints state=no_verified_keys, the key was not found with the current
Config.Cipher rules for this machine's WeChat build. That is not proof the
build is incompatible; it means this exact layout did not match. Do not loop;
review before retrying, or import existing authorized key material instead.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import time

KIT = pathlib.Path(__file__).resolve().parent
REPO = KIT.parent
READER_DIR = REPO / "projects" / "rion-wechat-reader"
REVIEWED = KIT / "reviewed-wcdb-key-tool" / "wcdb_key_tool_windows.py"
# Pinned hash of the reviewed MIT source; refuse to run if it was altered.
REVIEWED_SHA256 = "940783035ec54bbd4fe3bf0c7adc0250b31f25b8d08e1c38e4e8f1af612df6b4"

sys.path.insert(0, str(READER_DIR))
import rion_wechat_reader as reader  # noqa: E402
import rion_wechat_windows as win  # noqa: E402


def load_reviewed():
    data = REVIEWED.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != REVIEWED_SHA256:
        raise SystemExit(f"reviewed tool hash mismatch: {actual} (refusing to run)")
    spec = importlib.util.spec_from_file_location("reviewed_runtime", REVIEWED)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def private_dir(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if not reader.windows_private_acl(path, initialize=True) or not reader.safe_mode(path):
        raise SystemExit(f"output dir is not private (owner+SYSTEM only): {path}")


def scan(up, pid: int, root: pathlib.Path, deadline_s: int, budget_gib: int) -> tuple[dict, dict, dict]:
    root, pages = win.database_pages(root)
    dbs = [(str(p.relative_to(root)), str(p), p.stat().st_size, page[:16].hex(), page) for p, page in pages]
    salts = {page[:16].hex(): [] for _, page in pages}
    found: dict[str, str] = {}
    counts = {"bytes_attempted": 0, "bytes_read": 0}
    budget = budget_gib * 1024 ** 3
    deadline = time.monotonic() + deadline_s

    # Deterministic decoder self-check before touching any process.
    probe_key = bytes(range(32))
    literal = b"x'" + probe_key.hex().encode() + (b"12" * 16) + b"'"
    encoded = up._xor_repeat(literal, up.WINDOWS_CONFIG_XOR_MASK)
    assert (probe_key.hex(), "12" * 16) in up._windows_v411_config_key_candidates(encoded)

    with win.WindowsProcess(pid, read_memory=True) as process:
        identity = process.identity()
        regions = []
        address = 0
        while address < 1 << 47:
            if time.monotonic() >= deadline:
                raise SystemExit("deadline reached while enumerating regions")
            info = win.MemoryInfo()
            if not process.kernel.VirtualQueryEx(process.handle, address, C.byref(info), C.sizeof(info)):
                break
            base, size = int(info.base or 0), int(info.size)
            if size <= 0 or base + size <= address:
                raise SystemExit("invalid memory region")
            address = base + size
            if info.state == 0x1000 and not info.protect & (0x100 | 1) and info.protect & 0xEE:
                regions.append((base, size))

        def read(address: int, size: int) -> bytes:
            if time.monotonic() >= deadline or counts["bytes_attempted"] + size > budget:
                raise SystemExit("time or byte budget exhausted")
            counts["bytes_attempted"] += size
            buf, got = C.create_string_buffer(size), C.c_size_t()
            ok = process.kernel.ReadProcessMemory(process.handle, address, buf, size, C.byref(got))
            if not ok or got.value != size:
                return b""
            counts["bytes_read"] += got.value
            return buf.raw

        up._scan_windows_v411_config_cipher(process.pid, regions, read, read, dbs, salts, found, set(salts), lambda *a: None)
        if process.identity() != identity:
            raise SystemExit("bound process identity changed during scan")

    # Independent verification: every accepted key must pass real page-header HMAC.
    for _, page in pages:
        digest = page[:16].hex()
        if digest in found and not win.valid_raw_key(bytes.fromhex(found[digest]), page):
            raise SystemExit("internal error: candidate failed independent HMAC")
    return identity, counts, {"root": root, "pages": pages, "found": found}


def main() -> int:
    ap = argparse.ArgumentParser(description="Acquire WeChat keys and write a Reader config (this machine).")
    ap.add_argument("--pid", required=True, type=int, help="Main WeChat (Weixin/WeChat) process id")
    ap.add_argument("--database-root", required=True, type=pathlib.Path, help="This account's db_storage directory")
    ap.add_argument("--out", required=True, type=pathlib.Path, help="Private output directory for keys+config")
    ap.add_argument("--self-username", default=None, help="Your own wxid/account; auto-derived if omitted")
    ap.add_argument("--deadline", type=int, default=110, help="Max scan seconds (default 110)")
    ap.add_argument("--budget-gib", type=int, default=4, help="Max cumulative bytes read, GiB (default 4)")
    args = ap.parse_args()

    if sys.platform != "win32":
        raise SystemExit("this acquirer is Windows-only")
    if reader.sqlcipher_driver()[0] is None:
        raise SystemExit("sqlcipher3 driver not installed in this Python")

    up = load_reviewed()
    out = args.out.expanduser().resolve()
    private_dir(out)

    identity, counts, res = scan(up, args.pid, args.database_root, args.deadline, args.budget_gib)
    root, pages, found = res["root"], res["pages"], res["found"]
    print(json.dumps({"bound_dll_version": identity["dll_version"],
                      "bound_dll_sha256": identity["dll_sha256"],
                      "database_count": len(pages), "verified_salts": len(found),
                      "bytes_read": counts["bytes_read"]}, ensure_ascii=False))
    win.write_private_json(out / "identity.json", {"dll_version": identity["dll_version"],
                                                   "dll_sha256": identity["dll_sha256"],
                                                   "database_count": len(pages)})

    if not found:
        win.write_private_json(out / "result.json", {"state": "no_verified_keys", "counts": counts})
        print(json.dumps({"state": "no_verified_keys"}))
        return 1

    material = out / "material.json"
    keys_file = out / "reader-keys.json"
    win.write_private_json(material, {"schema_version": 2, "db_root": str(root), "keys": found})
    verified = reader.import_access_bundle(material, root, keys_file, verify=True, force=True, max_files=500)

    # Build a ready-to-use config.json via the Reader's own auto-discovery.
    config = out / "config.json"
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    cmd = [sys.executable, str(READER_DIR / "rion_wechat_reader.py"), "--config", str(config),
           "setup", "--database-root", str(root), "--keys-file", str(keys_file), "--force"]
    if args.self_username:
        cmd += ["--self-username", args.self_username]
    setup = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env, check=False)

    result = {"state": "material_verified", "verification": verified.get("verification"),
              "material_file": str(material), "keys_file": str(keys_file),
              "config_file": str(config) if config.exists() else None,
              "config_setup_rc": setup.returncode}
    win.write_private_json(out / "result.json", result)
    print(json.dumps(result, ensure_ascii=False))
    if not config.exists():
        print("NOTE: keys verified but setup did not write config.json; see its output:", file=sys.stderr)
        print(setup.stdout[-800:] or setup.stderr[-800:], file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
