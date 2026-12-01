#!/usr/bin/env python3
"""Back up the CRA Compass database and evidence storage.

SQLite deployments get a consistent copy made with the SQLite backup API.
PostgreSQL deployments are dumped with ``pg_dump`` (custom format).  Evidence
files are copied alongside the database so a restore is self-contained.

Usage:
    python scripts/backup.py [--output DIR] [--database-url URL] [--storage-dir DIR]
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path


def _sqlite_path(url: str) -> Path:
    if not url.startswith("sqlite:///"):
        raise ValueError("not a SQLite URL")
    return Path(url.removeprefix("sqlite:///")).expanduser().resolve()


def backup_sqlite(url: str, target: Path) -> None:
    source = _sqlite_path(url)
    if not source.exists():
        raise FileNotFoundError(f"database not found: {source}")
    with sqlite3.connect(source) as src, sqlite3.connect(target) as dst:
        src.backup(dst)
        result = dst.execute("PRAGMA integrity_check").fetchone()
        if not result or result[0] != "ok":
            raise RuntimeError(f"integrity check failed: {result}")


def backup_postgres(url: str, target: Path) -> None:
    if shutil.which("pg_dump") is None:
        raise RuntimeError("pg_dump is not installed; install the PostgreSQL client tools")
    dsn = url.replace("postgresql+psycopg://", "postgresql://").replace(
        "postgresql+psycopg2://", "postgresql://"
    )
    subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["pg_dump", "--format=custom", f"--file={target}", dsn],
        check=True,
    )


def backup_storage(storage_dir: Path, target: Path) -> int:
    if not storage_dir.exists():
        return 0
    count = 0
    with tarfile.open(target, "w:gz") as archive:
        for path in storage_dir.rglob("*"):
            if path.is_file():
                archive.add(path, arcname=path.relative_to(storage_dir))
                count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="backups")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", "sqlite:///./cra_compass.db"))
    parser.add_argument("--storage-dir", default=os.environ.get("STORAGE_DIR", "./storage"))
    args = parser.parse_args()

    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.output).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.database_url.startswith("sqlite"):
        db_target = out_dir / f"cra-compass-{stamp}.db"
        backup_sqlite(args.database_url, db_target)
    else:
        db_target = out_dir / f"cra-compass-{stamp}.dump"
        backup_postgres(args.database_url, db_target)

    storage_target = out_dir / f"cra-compass-{stamp}-storage.tar.gz"
    files = backup_storage(Path(args.storage_dir).expanduser().resolve(), storage_target)
    if files == 0:
        storage_target.unlink(missing_ok=True)

    print(f"database  -> {db_target}")
    print(f"storage   -> {storage_target if files else 'no stored objects'}")
    print(f"files     -> {files}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
