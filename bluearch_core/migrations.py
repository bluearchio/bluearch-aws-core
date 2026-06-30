"""SQLite initialization and legacy import helpers."""

from __future__ import annotations

import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List

from sqlalchemy.exc import IntegrityError

from .config import LEGACY_DB_CANDIDATES, PATHS
from .database import CoreMigrationLedger, get_session, initialize_database


@dataclass(frozen=True)
class ImportResult:
    source_path: str
    imported: bool
    tables_seen: int = 0
    tables_created: int = 0
    error: str | None = None


def migrate_database(import_legacy: bool = True, legacy_paths: Iterable[Path] | None = None) -> List[ImportResult]:
    """Initialize the core database and optionally import legacy SQLite files."""
    PATHS.ensure()
    db_existed = PATHS.db_path.exists()
    initialize_database()
    results: List[ImportResult] = []
    if import_legacy:
        candidates = list(legacy_paths or LEGACY_DB_CANDIDATES)
        for candidate in candidates:
            if candidate.exists() and candidate.resolve() != PATHS.db_path.resolve():
                results.append(import_legacy_database(candidate, backup_before_import=not db_existed))
    return results


def import_legacy_database(source: Path, backup_before_import: bool = True) -> ImportResult:
    """Import all non-SQLite internal tables from a legacy DB into core.

    Existing core tables are merged on common columns using INSERT OR IGNORE.
    Unknown product tables are copied into the core DB with their original schema.
    """
    source = source.expanduser()
    if _already_imported(source):
        return ImportResult(str(source), imported=False)

    if backup_before_import and PATHS.db_path.exists():
        backup = PATHS.db_path.with_suffix(f".{_safe_source_name(source)}.bak")
        shutil.copy2(PATHS.db_path, backup)

    tables_seen = 0
    tables_created = 0
    try:
        with sqlite3.connect(PATHS.db_path) as dest:
            dest.execute("PRAGMA foreign_keys=OFF")
            dest.execute("ATTACH DATABASE ? AS legacy", (str(source),))
            legacy_tables = [
                row[0]
                for row in dest.execute(
                    "SELECT name FROM legacy.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            for table in legacy_tables:
                tables_seen += 1
                if not _table_exists(dest, table):
                    create_sql = dest.execute(
                        "SELECT sql FROM legacy.sqlite_master WHERE type='table' AND name=?",
                        (table,),
                    ).fetchone()[0]
                    dest.execute(create_sql)
                    tables_created += 1
                _merge_table(dest, table)
            dest.commit()
            dest.execute("DETACH DATABASE legacy")
            dest.execute("PRAGMA foreign_keys=ON")
        _record_import(source, {"tables_seen": tables_seen, "tables_created": tables_created})
        return ImportResult(str(source), imported=True, tables_seen=tables_seen, tables_created=tables_created)
    except Exception as exc:
        return ImportResult(str(source), imported=False, tables_seen=tables_seen, tables_created=tables_created, error=str(exc))


def _already_imported(source: Path) -> bool:
    stat = source.stat()
    with get_session() as session:
        row = (
            session.query(CoreMigrationLedger)
            .filter_by(source_path=str(source), source_size=stat.st_size, source_mtime=stat.st_mtime)
            .first()
        )
        return row is not None


def _record_import(source: Path, details: dict) -> None:
    stat = source.stat()
    with get_session() as session:
        session.add(
            CoreMigrationLedger(
                source_path=str(source),
                source_size=stat.st_size,
                source_mtime=stat.st_mtime,
                details=details,
            )
        )
        try:
            session.flush()
        except IntegrityError:
            session.rollback()


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return (
        conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        is not None
    )


def _table_columns(conn: sqlite3.Connection, schema: str, table: str) -> list[str]:
    return [row[1] for row in conn.execute(f"PRAGMA {schema}.table_info({_quote_identifier(table)})").fetchall()]


def _merge_table(conn: sqlite3.Connection, table: str) -> None:
    legacy_cols = set(_table_columns(conn, "legacy", table))
    core_cols = set(_table_columns(conn, "main", table))
    common_cols = [col for col in _table_columns(conn, "legacy", table) if col in core_cols]
    if not legacy_cols or not core_cols or not common_cols:
        return
    column_sql = ", ".join(_quote_identifier(col) for col in common_cols)
    conn.execute(
        f"INSERT OR IGNORE INTO {_quote_identifier(table)} ({column_sql}) "
        f"SELECT {column_sql} FROM legacy.{_quote_identifier(table)}"
    )


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _safe_source_name(path: Path) -> str:
    return path.stem.replace(" ", "_").replace("/", "_")
