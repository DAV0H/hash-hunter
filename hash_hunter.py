#!/usr/bin/env python3
"""
hash_hunter.py - Find known-bad files by hash and catch unexpected file changes.

Commands:
  scan      Hash every file in a folder and match it against known-bad hashes
  baseline  Save a snapshot of every file's hash (file integrity monitoring)
  check     Compare a folder against a saved baseline: added / removed / modified
  hash      Print MD5, SHA-1 and SHA-256 for one file (handy for VirusTotal)

Usage:
  python3 hash_hunter.py scan ~/Downloads --bad samples/bad_hashes.txt
  python3 hash_hunter.py baseline /etc -o etc_baseline.json
  python3 hash_hunter.py check /etc --baseline etc_baseline.json
  python3 hash_hunter.py hash suspicious.bin

Known-bad lists can be plain text (one hash per line, # comments allowed)
or a MalwareBazaar CSV export. MD5, SHA-1 and SHA-256 are all supported.

Standard library only.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from datetime import datetime

HEX_RE = re.compile(r"\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
CHUNK = 1024 * 1024


def hash_file(path):
    """Return md5, sha1 and sha256 of a file in one pass."""
    hashers = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            for h in hashers.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashers.items()}


def walk(folder, max_mb, exclude):
    """Yield file paths under folder, skipping symlinks, huge and excluded files."""
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in exclude]
        for name in files:
            path = os.path.join(root, name)
            if os.path.islink(path) or name in exclude:
                continue
            try:
                if os.path.getsize(path) > max_mb * 1024 * 1024:
                    continue
            except OSError:
                continue
            yield path


def load_bad_hashes(path):
    """Load a known-bad list. Returns {hash: label}."""
    bad = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        sample = f.read(4096)
        f.seek(0)
        if "sha256_hash" in sample:  # MalwareBazaar CSV export
            rows = (l for l in f if not l.startswith("#"))
            for row in csv.DictReader(rows, skipinitialspace=True):
                label = (row.get("signature") or "").strip('" ') or "MalwareBazaar"
                for key in ("sha256_hash", "sha1_hash", "md5_hash"):
                    value = (row.get(key) or "").strip('" ').lower()
                    if value:
                        bad[value] = label
        else:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = HEX_RE.search(line)
                if m:
                    # anything after the hash is treated as a label
                    label = line[m.end():].strip(" ,;\t#") or "known bad"
                    bad[m.group(1).lower()] = label
    return bad


def cmd_scan(args):
    bad = load_bad_hashes(args.bad)
    print(f"Loaded {len(bad)} known-bad hashes from {args.bad}")
    hits, scanned, errors = [], 0, 0
    for path in walk(args.folder, args.max_mb, set(args.exclude)):
        try:
            hashes = hash_file(path)
        except OSError:
            errors += 1
            continue
        scanned += 1
        for algo, value in hashes.items():
            if value in bad:
                hits.append({"path": path, "algo": algo, "hash": value,
                             "label": bad[value]})
                break

    print(f"Scanned {scanned} files ({errors} unreadable)\n")
    if not hits:
        print("No known-bad files found.")
    else:
        print(f"[!] {len(hits)} MATCH(ES) FOUND:")
        for h in hits:
            print(f"  {h['path']}")
            print(f"     {h['algo']}={h['hash']}  ({h['label']})")
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"scanned": scanned, "matches": hits}, f, indent=2)
        print(f"\nResults saved to {args.json}")
    return 1 if hits else 0  # non-zero exit lets scripts/cron alert on hits


def cmd_baseline(args):
    files = {}
    for path in walk(args.folder, args.max_mb, set(args.exclude)):
        try:
            st = os.stat(path)
            files[os.path.relpath(path, args.folder)] = {
                "sha256": hash_file(path)["sha256"],
                "size": st.st_size,
                "mode": oct(st.st_mode & 0o7777),
                "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
            }
        except OSError:
            continue
    snapshot = {"folder": os.path.abspath(args.folder),
                "created": datetime.now().isoformat(timespec="seconds"),
                "files": files}
    with open(args.output, "w") as f:
        json.dump(snapshot, f, indent=2)
    print(f"Baseline of {len(files)} files saved to {args.output}")
    return 0


def cmd_check(args):
    with open(args.baseline) as f:
        snapshot = json.load(f)
    old = snapshot["files"]
    new = {}
    for path in walk(args.folder, args.max_mb, set(args.exclude)):
        try:
            st = os.stat(path)
            new[os.path.relpath(path, args.folder)] = {
                "sha256": hash_file(path)["sha256"],
                "mode": oct(st.st_mode & 0o7777),
            }
        except OSError:
            continue

    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    modified = sorted(p for p in set(old) & set(new)
                      if old[p]["sha256"] != new[p]["sha256"])
    perms = sorted(p for p in set(old) & set(new)
                   if old[p].get("mode") != new[p]["mode"] and p not in modified)

    print(f"Comparing {args.folder} to baseline from {snapshot['created']}\n")
    for label, items, mark in (("ADDED", added, "+"), ("REMOVED", removed, "-"),
                               ("MODIFIED", modified, "~"), ("PERMISSIONS CHANGED", perms, "!")):
        print(f"{label} ({len(items)}):")
        for p in items:
            extra = ""
            if mark == "!":
                extra = f"  {old[p]['mode']} -> {new[p]['mode']}"
            print(f"  {mark} {p}{extra}")
    changed = bool(added or removed or modified or perms)
    print("\nResult:", "CHANGES DETECTED" if changed else "no changes")
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"added": added, "removed": removed, "modified": modified,
                       "permissions_changed": perms}, f, indent=2)
    return 1 if changed else 0


def cmd_hash(args):
    for algo, value in hash_file(args.file).items():
        print(f"{algo:<7} {value}")
    print(f"\nLook it up: https://www.virustotal.com/gui/file/{hash_file(args.file)['sha256']}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Hash-based malware matching and file integrity monitoring.")
    sub = ap.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--max-mb", type=float, default=200,
                        help="skip files bigger than this (default 200 MB)")
    common.add_argument("--exclude", nargs="*", default=[".git", "__pycache__", "node_modules"],
                        help="folder or file names to skip")
    common.add_argument("--json", metavar="FILE", help="save results as JSON")

    s = sub.add_parser("scan", parents=[common], help="match files against known-bad hashes")
    s.add_argument("folder")
    s.add_argument("--bad", required=True, metavar="FILE", help="known-bad hash list")

    b = sub.add_parser("baseline", parents=[common], help="snapshot file hashes")
    b.add_argument("folder")
    b.add_argument("-o", "--output", default="baseline.json")

    c = sub.add_parser("check", parents=[common], help="compare against a baseline")
    c.add_argument("folder")
    c.add_argument("--baseline", required=True)

    h = sub.add_parser("hash", help="hash a single file")
    h.add_argument("file")

    args = ap.parse_args()
    if hasattr(args, "folder") and not os.path.isdir(args.folder):
        sys.exit(f"Not a folder: {args.folder}")
    handler = {"scan": cmd_scan, "baseline": cmd_baseline,
               "check": cmd_check, "hash": cmd_hash}[args.command]
    sys.exit(handler(args))


if __name__ == "__main__":
    main()
