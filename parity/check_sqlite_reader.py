"""Holds the agent's SQLite reader against SQLite itself.

The agent reads SQLite databases with a reader of its own, so that it
never opens a database on the endpoint with a program that might write to
it. This reads the same file both ways, and reports every table, row and
value on which the two do not agree.

    python parity\\check_sqlite_reader.py <database> [<database> ...]
    python parity\\check_sqlite_reader.py --made 40

A database is read with the write-ahead log (`-wal`) or the journal
(`-journal`) beside it, as the agent reads it. Nothing is written beside
the databases named: SQLite is given copies in a temporary folder.
`--made` makes that many databases of made-up tables and rows, of the
kinds that have gone wrong before (columns added later with defaults,
columns worked out when read, keys declared in every way, changes left
half made) and checks each.

Only counts and the names of tables and columns are printed, never a
value: a database from a real machine holds what its user did.
"""

import argparse
import json
import math
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile

AGENT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "agent")
SIDES = ("-wal", "-journal")


def reader_rows(path):
    """What the agent's reader reads: {table: (columns, keyed, {number: values} or [values], stopped)}."""
    run = subprocess.run(
        [
            "cargo", "test", "-q", "-p", "forensickle-parsers", "--lib",
            "written_out_for_comparison", "--", "--ignored", "--nocapture",
        ],
        cwd=AGENT,
        env={**os.environ, "FORENSICKLE_SQLITE": path},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    tables = {}
    for line in run.stdout.splitlines():
        if not line.startswith("ROW "):
            continue
        row = json.loads(line[4:])
        if "columns" in row:
            tables[row["table"]] = {"columns": row["columns"], "keyed": row["keyed"], "rows": [], "stopped": None}
        elif "stopped" in row:
            tables[row["table"]]["stopped"] = row["stopped"]
        else:
            tables[row["table"]]["rows"].append((row["number"], row["values"]))
    if run.returncode != 0 and not tables:
        return None, (run.stdout + run.stderr).strip().splitlines()[-12:]
    return tables, None


def plain(value):
    if isinstance(value, bytes):
        return {"blob": value.hex()}
    if isinstance(value, float):
        return {"real": repr(value)}
    return value


def sqlite_rows(path, folder):
    """What SQLite reads from a copy of the file and what is beside it."""
    copy = os.path.join(folder, "copy.sqlite")
    for name in [copy] + [copy + side for side in SIDES]:
        if os.path.exists(name):
            os.remove(name)
    shutil.copyfile(path, copy)
    for side in SIDES:
        if os.path.exists(path + side):
            shutil.copyfile(path + side, copy + side)
    db = sqlite3.connect(copy)
    db.text_factory = lambda raw: raw.decode("utf-8", "replace")
    tables = {}
    listed = db.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'").fetchall()
    for name, sql in [("sqlite_master", "")] + listed:
        if (sql or "").lstrip().upper().startswith("CREATE VIRTUAL"):
            continue
        quoted = '"' + name.replace('"', '""') + '"'
        try:
            info = db.execute(f"PRAGMA table_xinfo({quoted})").fetchall()
        except sqlite3.Error as error:
            tables[name] = {"error": str(error)}
            continue
        # A column worked out when read (hidden = 2) is not in the row.
        columns = [column[1] for column in info if column[6] in (0, 3)]
        names = ", ".join('"' + column.replace('"', '""') + '"' for column in columns)
        without = "WITHOUT ROWID" in (sql or "").upper().rsplit(")", 1)[-1]
        try:
            if without:
                rows = [(None, [plain(v) for v in row]) for row in db.execute(f"SELECT {names} FROM {quoted}")]
            else:
                rows = [
                    (row[0], [plain(v) for v in row[1:]])
                    for row in db.execute(f"SELECT rowid, {names} FROM {quoted}")
                ]
        except sqlite3.Error as error:
            tables[name] = {"error": str(error)}
            continue
        tables[name] = {"columns": columns, "rows": rows, "without": without}
    db.close()
    return tables


def same(ours, theirs, counts):
    if ours == theirs:
        return True
    number = lambda v: isinstance(v, int) and not isinstance(v, bool) or (isinstance(v, dict) and "real" in v)
    if number(ours) and number(theirs):
        a = float(ours["real"]) if isinstance(ours, dict) else ours
        b = float(theirs["real"]) if isinstance(theirs, dict) else theirs
        if a == b or (isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b)):
            # The same number, held as a whole number by one and not the other.
            counts["numbers_held_differently"] += isinstance(ours, dict) != isinstance(theirs, dict)
            return True
    return False


def check(path, folder, show):
    """Returns (tables, rows, values compared, list of what does not agree)."""
    faults = []
    counts = {"numbers_held_differently": 0}
    ours, failed = reader_rows(path)
    if ours is None:
        return 0, 0, 0, ["the reader did not open it: " + " | ".join(failed[-3:])], counts
    theirs = sqlite_rows(path, folder)
    compared_tables = compared_rows = compared_values = 0
    for name, their in theirs.items():
        if name == "sqlite_master":
            continue
        if "error" in their:
            faults.append(f"{name}: SQLite itself could not read it ({their['error']}); not compared")
            continue
        our = ours.get(name)
        if our is None:
            faults.append(f"{name}: the reader does not list this table")
            continue
        compared_tables += 1
        if our["stopped"]:
            faults.append(f"{name}: the reader stopped: {our['stopped']}")
        if [c.lower() for c in sorted(our["columns"])] != [c.lower() for c in sorted(their["columns"])]:
            faults.append(f"{name}: columns differ: reader {our['columns']}, SQLite {their['columns']}")
            continue
        place = {column.lower(): at for at, column in enumerate(our["columns"])}
        order = [place[column.lower()] for column in their["columns"]]
        arranged = [(number, [values[at] for at in order]) for number, values in our["rows"]]
        if their["without"]:
            key = lambda row: json.dumps(row[1], sort_keys=True)
            pairs = list(zip(sorted(arranged, key=key), sorted(their["rows"], key=key)))
            if len(arranged) != len(their["rows"]):
                faults.append(f"{name}: reader has {len(arranged)} rows, SQLite {len(their['rows'])}")
        else:
            mine, yours = dict(arranged), dict(their["rows"])
            if len(mine) != len(arranged):
                faults.append(f"{name}: the reader gave a row number more than once")
            missing, extra = yours.keys() - mine.keys(), mine.keys() - yours.keys()
            if missing or extra:
                faults.append(f"{name}: {len(missing)} rows SQLite has are not read; {len(extra)} read are not SQLite's")
            pairs = [((n, mine[n]), (n, yours[n])) for n in yours if n in mine]
        wrong = {}
        for (_, a), (_, b) in pairs:
            compared_rows += 1
            for column, x, y in zip(their["columns"], a, b):
                compared_values += 1
                if not same(x, y, counts):
                    wrong[column] = wrong.get(column, 0) + 1
                    if show:
                        print(f"      {name}.{column}: reader {x!r}, SQLite {y!r}")
        for column, count in wrong.items():
            faults.append(f"{name}.{column}: {count} values differ")
    for name in ours.keys() - theirs.keys():
        if ours[name]["rows"]:
            faults.append(f"{name}: read by the reader, not a table SQLite lists")
    return compared_tables, compared_rows, compared_values, faults, counts


# --- databases of made-up tables --------------------------------------------

TYPES = ["INTEGER", "TEXT", "REAL", "BLOB", "NUMERIC", "VARCHAR(20)", "BOOLEAN", "DATETIME", "BIGINT", "", "DOUBLE", "INT"]
DEFAULTS = [
    "0", "1", "-1", "42", "3.25", "-0.5", "'text'", "''", "'it''s, (so)'", "NULL", "TRUE", "FALSE",
    "x'00ff'", "(7)", "(-2)", "('in brackets')", "'12'", "'1.5'", "'abc'", "1e3", "0x10", "+5", "9223372036854775807",
    '"double quoted"', "(1 + 1)", "CURRENT_TIMESTAMP",
]
KEYS = [
    "id INTEGER PRIMARY KEY", "id INTEGER PRIMARY KEY AUTOINCREMENT", "id INTEGER PRIMARY\n\tKEY",
    "id INTEGER  PRIMARY   KEY NOT NULL", "id INTEGER NOT NULL PRIMARY KEY", "id INT PRIMARY KEY",
    "id TEXT PRIMARY KEY", "id INTEGER", '"id" INTEGER PRIMARY KEY', "[id] INTEGER PRIMARY KEY",
    "id INTEGER PRIMARY KEY DESC", "id INTEGER PRIMARY /* note */ KEY", "id INTEGER PRIMARY KEY ASC",
    "id INTEGER CONSTRAINT named PRIMARY KEY",
]


def value_for(rng, declared):
    kind = rng.choice(["int", "text", "real", "blob", "null", "big", "long"])
    if kind == "int":
        return rng.choice([0, 1, -1, 127, 128, 32767, 32768, 2**31, -(2**31) - 1, 2**47, 2**62, rng.randint(-10**6, 10**6)])
    if kind == "text":
        return rng.choice(["", "a", "made up", "12", "1.5", "naïve ☃", "x" * rng.randint(1, 60)])
    if kind == "real":
        return rng.choice([0.0, 1.0, -2.5, 1e100, 3.0, rng.random()])
    if kind == "blob":
        return bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
    if kind == "big":
        return rng.choice(["y" * rng.randint(400, 3000), bytes(rng.randrange(256) for _ in range(rng.randint(400, 3000)))])
    if kind == "long":
        return "z" * rng.randint(60, 300)
    return None


def make(path, rng):
    """Makes one database; returns a few words on what is in it."""
    for name in [path] + [path + side for side in SIDES]:
        if os.path.exists(name):
            os.remove(name)
    said = []
    db = sqlite3.connect(path, isolation_level=None)
    page = rng.choice([512, 1024, 4096, 8192])
    db.execute(f"PRAGMA page_size = {page}")
    if rng.random() < 0.15:
        db.execute("PRAGMA encoding = 'UTF-16le'")
        said.append("utf-16")
    wal = rng.random() < 0.3
    db.execute("PRAGMA journal_mode = " + ("WAL" if wal else "DELETE"))
    if wal:
        db.execute("PRAGMA wal_autocheckpoint = 0")
        said.append("wal")
    tables = []
    for t in range(rng.randint(1, 5)):
        name = f"t{t}"
        key = rng.choice(KEYS)
        columns = [key]
        names = []
        for c in range(rng.randint(1, 6)):
            column = f"c{c}"
            declared = rng.choice(TYPES)
            text = f"{column} {declared}"
            if rng.random() < 0.3:
                text += f" DEFAULT {rng.choice(DEFAULTS)}"
            if rng.random() < 0.15:
                text += " COLLATE NOCASE"
            columns.append(text)
            names.append((column, declared))
            if rng.random() < 0.2:
                how = rng.choice(["", " VIRTUAL", " STORED"])
                columns.append(f"g{c} {rng.choice(['INTEGER', 'TEXT', ''])} "
                               f"{rng.choice(['GENERATED ALWAYS AS', 'AS'])} (length({column})){how}")
        rules = []
        if key == "id INTEGER" and rng.random() < 0.7:
            rules.append(rng.choice(["PRIMARY KEY (id)", "PRIMARY  KEY(id)", "CONSTRAINT pk PRIMARY KEY (id)",
                                     "PRIMARY KEY (id, c0)", "UNIQUE (id)", "PRIMARY KEY (c0, id)"]))
        if rng.random() < 0.2:
            rules.append("CHECK (c0 IS NULL OR c0 = c0)")
        without = ""
        if rng.random() < 0.15 and ("PRIMARY" in key.upper() or any("PRIMARY" in r for r in rules)) \
                and "AUTOINCREMENT" not in key:
            without = " WITHOUT ROWID"
        try:
            db.execute(f"CREATE TABLE {name}({', '.join(columns + rules)}){without}")
        except sqlite3.Error:
            continue
        tables.append((name, names, without))

    def fill(name, names, without, count, start):
        for n in range(count):
            given = [c for c in names if rng.random() < 0.8]
            cols = ["id"] + [c for c, _ in given]
            values = [start + n] + [value_for(rng, d) for _, d in given]
            try:
                db.execute(f"INSERT INTO {name}({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", values)
            except sqlite3.Error:
                pass

    for name, names, without in tables:
        fill(name, names, without, rng.choice([0, 1, 3, 40, 400]), 1)
    # Columns added to tables that already have rows.
    for name, names, without in tables:
        for a in range(rng.choice([0, 0, 1, 2, 4])):
            declared = rng.choice(TYPES)
            default = rng.choice([d for d in DEFAULTS if d not in ("CURRENT_TIMESTAMP", "(1 + 1)")] + [None])
            text = f"a{a} {declared}" + (f" DEFAULT {default}" if default else "")
            try:
                db.execute(f"ALTER TABLE {name} ADD COLUMN {text}")
                names.append((f"a{a}", declared))
                said.append("added")
            except sqlite3.Error:
                pass
        fill(name, names, without, rng.choice([0, 2, 30]), 1000)
        if rng.random() < 0.3:
            db.execute(f"DELETE FROM {name} WHERE id % 3 = 0")
    if wal:
        # Left as it is with the log not yet folded in: copied, then closed.
        keep = path + ".keep"
        for side in ("", "-wal"):
            if os.path.exists(path + side):
                shutil.copyfile(path + side, keep + side)
        db.close()
        for side in ("", "-wal", "-shm"):
            if os.path.exists(path + side):
                os.remove(path + side)
        for side in ("", "-wal"):
            if os.path.exists(keep + side):
                os.replace(keep + side, path + side)
    else:
        db.close()
        if tables and rng.random() < 0.5:
            # A change left half made by a program that stops.
            name = rng.choice(tables)[0]
            child = (
                "import os, sqlite3, sys\n"
                "db = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
                "db.execute('PRAGMA cache_size = 3')\n"
                f"db.execute('PRAGMA synchronous = {rng.choice(['OFF', 'FULL'])}')\n"
                "db.execute('BEGIN')\n"
                f"db.execute(\"UPDATE {name} SET c0 = 'changed and never kept ' || hex(randomblob(40))\")\n"
                f"db.execute(\"INSERT INTO {name}(id, c0) SELECT id + 100000, c0 FROM {name}\")\n"
                f"db.execute(\"DELETE FROM {name} WHERE id % 5 = 1\")\n"
                "os._exit(0)\n"
            )
            subprocess.run([sys.executable, "-c", child, path])
            if os.path.exists(path + "-journal") and os.path.getsize(path + "-journal"):
                said.append("half made")
    return " ".join(sorted(set(said)))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("databases", nargs="*")
    parser.add_argument("--made", type=int, default=0, help="make this many databases and check each")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--show", action="store_true",
                        help="print the values that differ (never for a database from a real machine)")
    args = parser.parse_args()
    if not args.databases and not args.made:
        parser.error("name a database, or give --made")
    folder = tempfile.mkdtemp(prefix="sqlite_reader_")
    bad = 0
    total = [0, 0, 0]
    try:
        todo = [(path, "") for path in args.databases]
        rng = random.Random(args.seed)
        for n in range(args.made):
            path = os.path.join(folder, f"made_{n}.sqlite")
            todo.append((path, make(path, rng)))
        for path, said in todo:
            tables, rows, values, faults, counts = check(path, folder, args.show)
            total = [total[0] + tables, total[1] + rows, total[2] + values]
            beside = [side for side in SIDES if os.path.exists(path + side) and os.path.getsize(path + side)]
            label = os.path.basename(path) + (f" (+{', '.join(beside)})" if beside else "") + (f" [{said}]" if said else "")
            if tables == 0 and not faults:
                faults = ["nothing was compared"]
            print(f"{'ok  ' if not faults else 'FAIL'} {label}: {tables} tables, {rows} rows, {values} values")
            if counts["numbers_held_differently"]:
                print(f"       {counts['numbers_held_differently']} numbers equal but held as whole by one and not the other")
            for fault in faults:
                print(f"       {fault}")
            bad += bool(faults)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    print(f"\n{len(todo)} databases, {total[0]} tables, {total[1]} rows, {total[2]} values compared; {bad} not in agreement")
    return 1 if bad or not total[2] else 0


if __name__ == "__main__":
    sys.exit(main())
