#!/usr/bin/env python3
"""Restore a CRA Compass backup created by ``scripts/backup.py``.

Stop the API before restoring.  The existing database file is preserved as
``<name>.pre-restore`` so a failed restore can be rolled back by hand.

Usage:
    python scripts/restore.py BACKUP_FILE [--database-url URL] [--storage-dir DIR]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path


def restore_sqlite(backup: Path, url: str) -> Path:
    if not url.startswith("sqlite:///"):
        raise ValueError("backup file is SQLite but DATABASE_URL is not")
    target = Path(url.removeprefix("sqlite:///")).expanduser().resolve()
    if target.exists():
        shutil.copy2(target, target.with_suffix(target.suffix + ".pre-restore"))
    shutil.copy2(backup, target)
    return target


def restore_postgres(backup: Path, url: str) -> None:
    if shutil.which("pg_restore") is None:
        raise RuntimeError("pg_restore is not installed")
    dsn = url.replace("postgresql+psycopg://", "postgresql://").replace(
        "postgresql+psycopg2://", "postgresql://"
    )
    subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["pg_restore", "--clean", "--if-exists", f"--dbname={dsn}", str(backup)],
        check=True,
    )


def restore_storage(archive: Path, storage_dir: Path) -> int:
    storage_dir.mkdir(parents=True, exist_ok=True)
    root = storage_dir.resolve()
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        for member in members:
            if not str((storage_dir / member.name).resolve()).startswith(str(root)):
                raise RuntimeError(f"unsafe archive member: {member.name}")
        tar.extractall(storage_dir, members=members, filter="data")
    return len(members)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("--storage-archive", type=Path)
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", "sqlite:///./cra_compass.db"))
    parser.add_argument("--storage-dir", default=os.environ.get("STORAGE_DIR", "./storage"))
    args = parser.parse_args()

    if not args.backup.exists():
        print(f"backup not found: {args.backup}", file=sys.stderr)
        return 1

    if args.backup.suffix == ".db":
        print(f"database restored -> {restore_sqlite(args.backup, args.database_url)}")
    else:
        restore_postgres(args.backup, args.database_url)
        print("database restored from dump")

    if args.storage_archive:
        print(f"storage restored -> {restore_storage(args.storage_archive, Path(args.storage_dir))} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
