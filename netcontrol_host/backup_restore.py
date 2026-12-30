"""Safe local SQLite backup/restore utilities for NETCONTROL's current runtime."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_NAMES = ("auth.sqlite3", "network.sqlite3")
MANIFEST = "manifest.json"


def _integrity(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"Database not found: {path.name}")
    with sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True, timeout=15) as db:
        result = db.execute("PRAGMA integrity_check").fetchone()
    if not result or result[0] != "ok":
        raise RuntimeError(f"SQLite integrity check failed for {path.name}: {result[0] if result else 'no result'}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _online_copy(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(source), timeout=30) as src, sqlite3.connect(str(destination), timeout=30) as dst:
        src.backup(dst)
        dst.execute("PRAGMA integrity_check")
    _integrity(destination)


def create_backup(data_dir: Path, backup_root: Path) -> Path:
    data_dir = data_dir.resolve()
    if not data_dir.is_dir():
        raise FileNotFoundError(f"Data directory not found: {data_dir}")
    backup_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = backup_root.resolve() / f"netcontrol-{stamp}"
    target.mkdir(parents=True, exist_ok=False)
    entries: dict[str, dict[str, object]] = {}
    try:
        for name in DB_NAMES:
            source = data_dir / name
            if not source.exists():
                continue
            _integrity(source)
            dest = target / name
            _online_copy(source, dest)
            entries[name] = {"sha256": _sha256(dest), "size_bytes": dest.stat().st_size}
        if not entries:
            raise RuntimeError("No NETCONTROL SQLite databases were found")
        manifest = {
            "format": 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "databases": entries,
            "note": "Local SQLite backup; copy off-host separately for disaster recovery.",
        }
        (target / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return target
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise


def _load_backup(backup_dir: Path) -> dict[str, dict[str, object]]:
    if backup_dir.is_symlink():
        raise ValueError("Backup directory must not be a symlink")
    backup_dir = backup_dir.resolve(strict=True)
    if not backup_dir.is_dir():
        raise ValueError("Backup path is not a directory")
    manifest_path = backup_dir / MANIFEST
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("Backup manifest is missing or unsafe")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("format") != 1 or not isinstance(manifest.get("databases"), dict):
        raise ValueError("Unsupported or invalid backup manifest")
    entries = manifest["databases"]
    if not entries or set(entries) - set(DB_NAMES):
        raise ValueError("Backup contains no databases or unexpected database names")
    for name, info in entries.items():
        path = backup_dir / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Backup database is missing or unsafe: {name}")
        if not isinstance(info, dict):
            raise ValueError(f"Invalid backup metadata: {name}")
        expected_hash = info.get("sha256")
        expected_size = info.get("size_bytes")
        if not isinstance(expected_hash, str) or len(expected_hash) != 64 or any(c not in "0123456789abcdef" for c in expected_hash):
            raise ValueError(f"Invalid checksum metadata: {name}")
        if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
            raise ValueError(f"Invalid size metadata: {name}")
        if path.stat().st_size != expected_size or _sha256(path) != expected_hash:
            raise ValueError(f"Backup checksum or size mismatch: {name}")
        _integrity(path)
    return entries


def verify_backup(backup_dir: Path) -> dict[str, object]:
    """Validate manifest, file sizes, SHA-256 hashes and SQLite integrity without writes."""
    entries = _load_backup(backup_dir)
    return {
        "status": "verified",
        "backup_dir": str(backup_dir.resolve()),
        "databases_verified": sorted(entries),
        "database_count": len(entries),
        "checks": ["manifest", "file_size", "sha256", "sqlite_integrity"],
    }


def _apply_backup(backup_dir: Path, entries: dict[str, dict[str, object]], data_dir: Path) -> None:
    staged = data_dir / ".netcontrol-restore-staging"
    if staged.is_symlink():
        raise ValueError("Restore staging path must not be a symlink")
    if staged.exists():
        shutil.rmtree(staged)
    staged.mkdir()
    try:
        for name in entries:
            _online_copy(backup_dir / name, staged / name)
        for name in entries:
            target = data_dir / name
            if target.is_symlink():
                raise ValueError(f"Refusing to restore through symlink: {name}")
            with sqlite3.connect(str(staged / name), timeout=30) as src, sqlite3.connect(str(target), timeout=30) as dst:
                src.backup(dst)
            _integrity(target)
    finally:
        shutil.rmtree(staged, ignore_errors=True)


def restore_backup(backup_dir: Path, data_dir: Path, safety_root: Path) -> Path:
    if backup_dir.is_symlink():
        raise ValueError("Backup directory must not be a symlink")
    backup_dir = backup_dir.resolve(strict=True)
    entries = _load_backup(backup_dir)
    if data_dir.is_symlink():
        raise ValueError("Data directory must not be a symlink")
    data_dir = data_dir.resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    for name in DB_NAMES:
        if (data_dir / name).is_symlink():
            raise ValueError(f"Refusing to restore through symlink: {name}")

    # Snapshot all current databases before changing any target.
    has_live_data = any((data_dir / n).exists() for n in DB_NAMES)
    safety = create_backup(data_dir, safety_root) if has_live_data else None
    try:
        _apply_backup(backup_dir, entries, data_dir)
    except Exception as restore_error:
        if safety is not None:
            try:
                safety_entries = _load_backup(safety)
                _apply_backup(safety, safety_entries, data_dir)
            except Exception as rollback_error:
                raise RuntimeError(
                    f"Restore failed ({restore_error}); automatic rollback also failed ({rollback_error}). "
                    f"Preserve recovery backup at {safety} and keep NETCONTROL stopped."
                ) from restore_error
        raise RuntimeError(
            f"Restore failed; previous data was {'automatically restored' if safety else 'not present'}. "
            f"Original error: {restore_error}"
        ) from restore_error
    return safety or Path()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create or restore a NETCONTROL local SQLite backup")
    parser.add_argument("action", choices=("backup", "verify", "restore"))
    parser.add_argument("--data-dir", type=Path, default=Path(os.getenv("NETCONTROL_DATA_DIR", "/var/lib/netcontrol")))
    parser.add_argument("--backup-root", type=Path, default=Path("./backups"))
    parser.add_argument("--backup-dir", type=Path, help="Existing backup directory for restore")
    parser.add_argument("--confirm", action="store_true", help="Required to perform a restore")
    args = parser.parse_args(argv)
    try:
        if args.action == "backup":
            result = create_backup(args.data_dir, args.backup_root)
            print(f"Backup created: {result}")
        elif args.action == "verify":
            if not args.backup_dir:
                parser.error("verify requires --backup-dir")
            print(json.dumps(verify_backup(args.backup_dir), indent=2, ensure_ascii=False))
        else:
            if not args.confirm:
                parser.error("restore requires --confirm; stop the NETCONTROL service before restoring")
            if not args.backup_dir:
                parser.error("restore requires --backup-dir")
            safety = restore_backup(args.backup_dir, args.data_dir, args.backup_root)
            print("Restore completed. Pre-restore backup: " + (str(safety) if safety else "none (data directory was empty)"))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
