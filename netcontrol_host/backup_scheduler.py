"""Cron-friendly, verified NETCONTROL SQLite backup and safe retention."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from .backup_restore import _load_backup, create_backup

_BACKUP_NAME = re.compile(r"^netcontrol-(\d{8}T\d{12}Z)$")


def prune_backups(backup_root: Path, retain: int = 14) -> list[Path]:
    """Remove only verified NETCONTROL backups directly under backup_root.

    Unknown folders, symlinks, malformed manifests, and checksum/integrity
    failures are deliberately left untouched. At least one backup is retained.
    """
    if isinstance(retain, bool) or not isinstance(retain, int) or retain < 1:
        raise ValueError("retain must be an integer greater than or equal to 1")
    root = backup_root.resolve()
    if not root.exists():
        return []
    if not root.is_dir() or backup_root.is_symlink():
        raise ValueError("backup root must be a real directory, not a symlink")

    verified: list[Path] = []
    for candidate in root.iterdir():
        if candidate.is_symlink() or not candidate.is_dir():
            continue
        if not _BACKUP_NAME.fullmatch(candidate.name):
            continue
        try:
            _load_backup(candidate)
        except Exception:  # Preserve malformed, unreadable or corrupt candidates; never purge them.
            continue
        verified.append(candidate)

    verified.sort(key=lambda path: path.name, reverse=True)
    removed: list[Path] = []
    for old in verified[retain:]:
        # Re-check direct parent immediately before deletion.
        if old.parent != root or old.is_symlink():
            continue
        import shutil
        shutil.rmtree(old)
        removed.append(old)
    return removed


def run_backup_job(data_dir: Path, backup_root: Path, retain: int = 14) -> dict[str, object]:
    """Create and verify a backup, then apply retention only on success."""
    if isinstance(retain, bool) or not isinstance(retain, int) or retain < 1:
        raise ValueError("retain must be an integer greater than or equal to 1")
    backup = create_backup(data_dir, backup_root)
    entries = _load_backup(backup)
    removed = prune_backups(backup_root, retain=retain)
    return {
        "status": "success",
        "backup_dir": str(backup),
        "databases_verified": sorted(entries),
        "retention": retain,
        "removed_backups": [str(path) for path in removed],
        "offsite_copy": "not_configured",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create, verify and retain NETCONTROL SQLite backups")
    parser.add_argument("--data-dir", type=Path, default=Path(os.getenv("NETCONTROL_DATA_DIR", "/var/lib/netcontrol")))
    parser.add_argument("--backup-root", type=Path, default=Path("/var/backups/netcontrol"))
    parser.add_argument("--retain", type=int, default=14, help="Number of newest verified backups to keep (minimum 1)")
    args = parser.parse_args(argv)
    try:
        result = run_backup_job(args.data_dir, args.backup_root, args.retain)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(f"ERROR: backup job failed; retention was not applied: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
