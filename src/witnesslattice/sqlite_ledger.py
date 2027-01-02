"""Open an operator-controlled SQLite database for serialized ledger updates."""

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path


def ensure_database(database: Path) -> None:
    try:
        fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(fd)
    except FileExistsError:
        if not stat.S_ISREG(database.lstat().st_mode):
            raise ValueError("Ledger requires a regular database file") from None


@contextmanager
def write_transaction(database: Path, *, require_existing: bool = False) -> Iterator[sqlite3.Connection]:
    target = database.absolute().as_uri() + "?mode=rw" if require_existing else database
    with closing(sqlite3.connect(target, timeout=5.0, uri=require_existing)) as connection:
        connection.row_factory = sqlite3.Row
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
