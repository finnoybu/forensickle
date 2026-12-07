"""Makes the databases the SQLite reader is tested against.

They are made by SQLite itself, so that what the reader is held to is what
SQLite writes and not what the reader's author believes it writes. Every
value in them is made up.

    python make_sqlite_fixtures.py

writes, beside this file:

    shapes.sqlite              tables whose rows are shaped by how the table
                               was declared and later changed
    unfinished.sqlite          a database a change was being made to when
    unfinished.sqlite-journal  the program making it stopped
"""

import os
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def shapes(path):
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("PRAGMA page_size = 512")
    db.execute("PRAGMA journal_mode = DELETE")

    # Columns added after rows were written, each with a default.
    db.execute("CREATE TABLE grown(id INTEGER PRIMARY KEY, name TEXT)")
    db.executemany("INSERT INTO grown(name) VALUES (?)", [("first",), ("second",)])
    db.commit()
    for column in (
        "count INTEGER DEFAULT 7",
        "label TEXT DEFAULT 'none, yet'",
        "ratio REAL DEFAULT 1.5",
        "below INTEGER DEFAULT -3",
        "flag BOOLEAN DEFAULT TRUE",
        "bytes BLOB DEFAULT x'0a1b'",
        "bracketed INTEGER DEFAULT (12)",
        "as_text TEXT DEFAULT 5",
        "as_number INTEGER DEFAULT '9'",
        "empty TEXT DEFAULT NULL",
        "plain TEXT",
        "quoted TEXT DEFAULT 'it''s'",
    ):
        db.execute(f"ALTER TABLE grown ADD COLUMN {column}")
    db.execute(
        "INSERT INTO grown(name, count, label, ratio, below, flag, bytes, bracketed,"
        " as_text, as_number, empty, plain, quoted)"
        " VALUES ('third', 1, 'set', 2.5, 4, 0, x'ff', 2, 'six', 3, 'full', 'p', 'q')"
    )

    # A column worked out from others when read is not in the row; one
    # declared STORED is.
    db.execute(
        "CREATE TABLE worked(id INTEGER PRIMARY KEY, width INTEGER,"
        " area INTEGER GENERATED ALWAYS AS (width * height) VIRTUAL,"
        " height INTEGER,"
        " short INTEGER AS (width + 1),"
        " kept INTEGER AS (width + height) STORED,"
        " note TEXT)"
    )
    db.execute("INSERT INTO worked(width, height, note) VALUES (3, 4, 'after')")

    # The key declared with other space than one between its words, with a
    # comment in it, and as a rule about the table.
    db.execute("CREATE TABLE spaced(id INTEGER PRIMARY\n\t  KEY\tAUTOINCREMENT, name TEXT)")
    db.execute("CREATE TABLE noted(id INTEGER PRIMARY /* the row */ KEY, name TEXT)")
    db.execute("CREATE TABLE ruled(id INTEGER, name TEXT, PRIMARY  KEY (id))")
    for table in ("spaced", "noted", "ruled"):
        db.executemany(f"INSERT INTO {table}(name) VALUES (?)", [("one",), ("two",)])

    # Words that look like the reader's keywords, where they are not.
    db.execute(
        "CREATE TABLE tricky(\"primary key\" TEXT, note TEXT DEFAULT 'PRIMARY KEY, (x)',"
        " [as (x)] INTEGER DEFAULT 2, last TEXT)"
    )
    db.execute("INSERT INTO tricky(\"primary key\", last) VALUES ('a', 'z')")
    db.commit()
    db.close()


CHILD = r"""
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("PRAGMA cache_size = 5")
db.execute("BEGIN")
db.execute("UPDATE entries SET state = 'changed', filler = hex(randomblob(60))")
db.execute("INSERT INTO entries(state, filler) SELECT 'new', filler FROM entries")
# Stops with the change half made: no commit, no clean-up.
os._exit(0)
"""


def unfinished(path):
    for name in (path, path + "-journal"):
        if os.path.exists(name):
            os.remove(name)
    db = sqlite3.connect(path)
    db.execute("PRAGMA page_size = 512")
    db.execute("PRAGMA journal_mode = DELETE")
    db.execute("CREATE TABLE entries(id INTEGER PRIMARY KEY, state TEXT, filler TEXT)")
    db.executemany(
        "INSERT INTO entries(state, filler) VALUES ('as it was', ?)",
        [(f"{n:04d}" + "." * 116,) for n in range(200)],
    )
    db.commit()
    db.close()
    subprocess.run([sys.executable, "-c", CHILD, path], check=True)
    if not os.path.getsize(path + "-journal"):
        raise SystemExit("no journal was left")


if __name__ == "__main__":
    shapes(os.path.join(HERE, "shapes.sqlite"))
    unfinished(os.path.join(HERE, "unfinished.sqlite"))
