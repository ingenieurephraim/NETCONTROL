"""Read-only security posture audit for a NETCONTROL SQLite installation."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping

DB_NAMES = ("auth.sqlite3", "network.sqlite3")
SECRET_NAMES = ("NETCONTROL_AUTH_SECRET", "NETCONTROL_ENCRYPTION_KEY", "NETCONTROL_SECRETS_KEY")


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    target: str | None = None


def _mode_findings(path: Path, target: str) -> list[Finding]:
    try:
        mode = stat.S_IMODE(path.stat(follow_symlinks=False).st_mode)
    except OSError as exc:
        return [Finding("permission.inspect_failed", "warning", f"Cannot inspect permissions ({type(exc).__name__}).", target)]
    findings: list[Finding] = []
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        findings.append(Finding("permission.group_or_world_writable", "critical", "Path is writable by group or other users.", target))
    if mode & (stat.S_IRWXO):
        findings.append(Finding("permission.other_access", "warning", "Path grants permissions to other users.", target))
    return findings


def _db_integrity(path: Path) -> tuple[bool, str]:
    try:
        with sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True, timeout=5) as db:
            row = db.execute("PRAGMA integrity_check").fetchone()
        return bool(row and row[0] == "ok"), "ok" if row else "no integrity result"
    except (OSError, sqlite3.Error) as exc:
        return False, type(exc).__name__


def evaluate_security(data_dir: Path, environ: Mapping[str, str] | None = None) -> dict[str, object]:
    """Inspect configuration, local path permissions and SQLite integrity; never mutate."""
    env = os.environ if environ is None else environ
    root = data_dir.expanduser().absolute()
    findings: list[Finding] = []
    if not root.exists():
        findings.append(Finding("data_dir.missing", "critical", "Configured data directory does not exist.", str(root)))
    elif root.is_symlink() or not root.is_dir():
        findings.append(Finding("data_dir.invalid", "critical", "Data directory must be a real directory, not a symlink.", str(root)))
    else:
        findings.extend(_mode_findings(root, str(root)))

    for name in SECRET_NAMES:
        value = str(env.get(name, ""))
        if not value:
            findings.append(Finding("secret.missing", "critical" if name == "NETCONTROL_AUTH_SECRET" else "warning", f"{name} is not configured.", name))
        elif name == "NETCONTROL_AUTH_SECRET" and len(value) < 32:
            findings.append(Finding("secret.too_short", "critical", "Authentication secret is shorter than 32 characters.", name))
        elif value.lower() in {"change-me", "changeme", "secret", "password", "test-only-secret-not-for-production"}:
            findings.append(Finding("secret.placeholder", "critical", "A known placeholder secret is configured.", name))

    inspected = 0
    if root.is_dir() and not root.is_symlink():
        for name in DB_NAMES:
            path = root / name
            if not path.exists():
                continue
            inspected += 1
            if path.is_symlink() or not path.is_file():
                findings.append(Finding("database.invalid_path", "critical", "Database path must be a regular file, not a symlink.", name))
                continue
            findings.extend(_mode_findings(path, name))
            ok, detail = _db_integrity(path)
            if not ok:
                findings.append(Finding("database.integrity_failed", "critical", f"SQLite integrity check failed ({detail}).", name))
    if inspected == 0:
        findings.append(Finding("database.none_found", "warning", "No NETCONTROL SQLite database files were found in the data directory.", str(root)))

    rank = {"critical": 3, "warning": 2, "info": 1}
    highest = max((rank[f.severity] for f in findings), default=0)
    status = "critical" if highest == 3 else "review" if highest == 2 else "ok"
    return {
        "status": status,
        "read_only": True,
        "data_directory": str(root),
        "databases_inspected": inspected,
        "finding_count": len(findings),
        "findings": [asdict(item) for item in findings],
        "limitations": [
            "This is a local configuration and SQLite integrity audit, not a penetration test.",
            "It does not verify cloud firewall rules, TLS termination, backups off-host, or live tenant isolation.",
            "Secret values are never included in the report.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only NETCONTROL local security posture audit")
    parser.add_argument("--data-dir", type=Path, default=Path(os.getenv("NETCONTROL_DATA_DIR", "/var/lib/netcontrol")))
    parser.add_argument("--output", type=Path, help="Optional JSON report destination")
    args = parser.parse_args(argv)
    report = evaluate_security(args.data_dir)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 2 if report["status"] == "critical" else 0


if __name__ == "__main__":
    raise SystemExit(main())
