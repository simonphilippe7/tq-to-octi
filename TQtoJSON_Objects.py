#!/usr/bin/env python3
# Exports the ThreatQ objects other than indicators (MariaDB) to JSON Lines, read by JSONtoOCTI_Objects.py
# and JSONtoOCTI_Files.py. 1 file per object type, 1 line = 1 non-deleted object with its sources, attributes,
# descriptions, tags and links. Tables and columns are detected in the database: nothing is assumed.
# An unreadable object is logged and skipped, the export goes on.
#
# --dry-run: only displays the plan (types, tables found, volumes).
# Settings (database, prefix, folders, source filter): config.py. Run options: on the command line (--help).
# Output lines: HH:MM:SS  [INFO|WARNING|ERROR|STOP]  message.
# Run: python3 TQtoJSON_Objects.py [--dry-run] [--test-limit N] [--only CODE ...] (output also written to OUTPUTS/)
# Requirements: pip install pymysql

import argparse
import datetime
import decimal
import json
import os
import sys
import time
from collections import Counter


def log(msg):
    """One output line: time, then the label ([INFO], [WARNING], [ERROR] or [STOP]) given in msg."""
    print(time.strftime("%H:%M:%S") + "  " + msg, flush=True)


def stop(msg):
    """Logs a [STOP] line and ends the script (exit code 1)."""
    log("[STOP] " + msg)
    sys.exit(1)


def progress(done, remaining, started, unit="lines"):
    """Rate and estimated time left, e.g. " (850 lines/s, ~45 min left)". Empty during the first second."""
    elapsed = time.time() - started
    if done <= 0 or elapsed < 1:
        return ""
    rate = done / elapsed
    left = int(max(remaining, 0) / rate)
    if left >= 3600:
        eta = f"{left // 3600} h {left % 3600 // 60:02d} min"
    elif left >= 60:
        eta = f"{left // 60} min"
    else:
        eta = f"{left} s"
    return f" ({rate:.1f} {unit}/s, ~{eta} left)" if rate < 10 else f" ({rate:.0f} {unit}/s, ~{eta} left)"


# Run options (python3 TQtoJSON_Objects.py --help), read first: --help needs neither config.py nor PyMySQL
parser = argparse.ArgumentParser(description="Exports the ThreatQ objects other than indicators to JSON Lines.")
parser.add_argument("--dry-run", action="store_true",
                    help="display the plan only (types, tables found, volumes), export nothing")
parser.add_argument("--test-limit", type=int, default=0, metavar="N",
                    help="export the first N objects of each type only (test). Default 0 = everything")
parser.add_argument("--only", nargs="+", default=[], metavar="CODE",
                    help="export these types only, object_definitions codes shown in the plan "
                         "(e.g. --only adversary event). Default: all non-excluded types")
args = parser.parse_args()

# Settings shared by all the scripts: config.py, in the scripts folder
# No __pycache__ folder: config.py is not compiled to disk (the compiled copy would hold its secrets)
sys.dont_write_bytecode = True
try:
    import config  # noqa: E402
except ImportError:
    stop("config.py not found: put it in the scripts folder, then fill it in (see the README)")
import pymysql  # noqa: E402
import pymysql.cursors  # noqa: E402

DB = dict(config.DB, charset="utf8mb4")
FILE_PREFIX = config.FILE_PREFIX
JSON_DIR = config.JSON_DIR          # output files, created if missing
OUTPUT_DIR = config.OUTPUT_DIR      # logs, created if missing
LOG_TO_FILE = config.LOG_TO_FILE    # True: terminal output also written to <OUTPUT_DIR>/<script name>_<YYYYMMDD_HHMMSS>.log

TEST_LIMIT = args.test_limit        # 0 = full export, x = test limit (per type)
DRY_RUN = args.dry_run              # True = plan only (nothing is exported)
ONLY = set(args.only)               # empty = all non-excluded types

# Types not exported (object_definitions codes). Indicators: TQtoJSON_Indicators.py
EXCLUDE = {"indicator", "campaign", "course_of_action"}

# Source filter per type (config.py): a listed type only exports the objects having one of these sources, with the
# content of these sources only. The "indicator" key is read by TQtoJSON_Indicators.py only. {} = no filter
SOURCE_FILTER = getattr(config, "SOURCE_FILTER", {})
if not isinstance(SOURCE_FILTER, dict):
    stop('SOURCE_FILTER in config.py must be a dictionary, e.g. {"vulnerability": ["<ThreatQ source name>"]}')
SOURCE_FILTER = {code: ([names] if isinstance(names, str) else names)
                 for code, names in SOURCE_FILTER.items() if code != "indicator"}

# Output file name per object_definitions code: <FILE_PREFIX>_<name>.jsonl (default: ThreatQ table name)
FILE_NAMES = {
    "adversary": "intrusion_sets",
    "event": "reports",
    "identity": "organizations",
    "incident": "incidents",
    "attack_pattern": "attack_patterns",
    "malware": "malwares",
    "attachment": "files",
    "signature": "yara",
    "tool": "tools",
    "vulnerability": "vulnerabilities",
}

# Types whose name is added to the links pointing to them (e.g. the CVE name in the links of a report)
LINK_NAMES = {"vulnerability"}

# TLP order: the most restrictive one is kept
TLP_RANK = {"CLEAR": 1, "WHITE": 1, "GREEN": 2, "AMBER": 3, "AMBER+STRICT": 4, "RED": 5}

# Column read as the object name (tq_name): the first one that exists in the type's table
NAME_COLUMNS = ("value", "name", "title")
# Column read as text in the descriptions table: the first one that exists
TEXT_COLUMNS = ("value", "description", "content", "body")

# Tables common to all types (the script stops if a column is missing)
REQUIRED = {
    "object_definitions": ["id", "code"],
    "object_links": ["src_object_type_id", "src_object_id", "dest_object_type_id", "dest_object_id", "deleted_at"],
    "sources": ["id", "name", "default_tlp_id"],
    "tlp": ["id", "name"],
    "attributes": ["id", "name"],
    "tagged_objects": ["tag_id", "object_id", "object_type_id"],
    "tags": ["id", "name"],
}

# Fields added by the script: a column with the same name in a type's table blocks that type (see the plan)
ADDED = {"tq_id", "tq_type", "tq_name", "type_name", "status_name", "sources", "attributes", "descriptions",
         "tags", "links_out", "links_in", "links", "tlp", "tlp_attribute", "content_tlps"}


def conv(v):
    """Converts MariaDB types that are not natively JSON-serializable."""
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat()
    if isinstance(v, datetime.timedelta):
        return str(v)
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, (bytes, bytearray)):
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError:
            return v.hex()
    return str(v)


def unhex(v):
    """Decodes a text sent in hexadecimal by the query (HEX(CONVERT(... USING utf8mb4)))."""
    if v is None:
        return None
    return bytes.fromhex(v).decode("utf-8")


# Gathered fields whose texts are sent in hexadecimal: keys decoded in each item, None = list of texts
HEX_FIELDS = {"sources": ("name", "value"), "attributes": ("name", "value"), "descriptions": None, "tags": None}


def unhex_field(k, items):
    """Decodes the hexadecimal texts of a gathered field (see HEX_FIELDS)."""
    if k not in HEX_FIELDS:
        return items
    keys = HEX_FIELDS[k]
    if keys is None:
        return [unhex(x) for x in items]
    for item in items:
        for key in keys:
            item[key] = unhex(item.get(key))
    return items


def reconnect(old):
    """New connection after a read error, with the session settings."""
    try:
        old.close()
    except Exception:
        pass
    cn = pymysql.connect(**DB)
    with cn.cursor() as c:
        c.execute("SET SESSION group_concat_max_len = 4294967295")
        c.execute("SET SESSION net_write_timeout = 3600")
    return cn


def alive(colset, alias):
    """Filter on deleted rows, only if the table has a deleted_at column."""
    return f" AND {alias}.deleted_at IS NULL" if "deleted_at" in colset else ""


def in_filter(d, alias):
    """Condition on the source of a row of a related table (source_id column), only for a type of SOURCE_FILTER."""
    if not d.get("filter"):
        return ""
    return f" AND {alias}.source_id IN (" + ",".join(str(int(i)) for i in d["filter"]) + ")"


def scope(d, alias="t"):
    """Objects in scope: not deleted, and for a type of SOURCE_FILTER, with at least one of its sources."""
    sql = alive(cols[d["table"]], alias)
    if d.get("filter"):
        sql += (f" AND EXISTS (SELECT 1 FROM `{d['sources']}` fx WHERE fx.{d['code']}_id = {alias}.id"
                + in_filter(d, "fx") + alive(cols[d["sources"]], "fx") + ")")
    return sql


def find_table(code):
    """Main table of a type: code (custom objects), otherwise plural (adversary -> adversaries, event -> events)."""
    candidates = [code, code + "s"]
    if code.endswith("y"):
        candidates.append(code[:-1] + "ies")
    for t in candidates:
        if t in cols and "id" in cols[t]:
            return t
    return None


def child(code, suffix, needed):
    """Table related to a type (code_attributes, code_sources...): kept if it has the code_id key and the needed columns."""
    t = f"{code}_{suffix}"
    if t in cols and {f"{code}_id", *needed} <= cols[t]:
        return t
    return None


def attribute_sources(code, attributes):
    """Sources of the attribute values (code_attribute_sources): kept if it has code_attribute_id and source_id."""
    t = f"{code}_attribute_sources"
    if attributes and "id" in cols[attributes] and {f"{code}_attribute_id", "source_id"} <= cols.get(t, set()):
        return t
    return None


def lookup(code, suffix, column, main):
    """Name table (code_types, code_statuses): kept if it has id and name, and if the main table has the column."""
    t = f"{code}_{suffix}"
    if column in main and {"id", "name"} <= cols.get(t, set()):
        return t
    return None


def build_sql(d, after_id=0):
    """Export query of a type: table columns + fields gathered by subqueries, objects with id > after_id."""
    # Texts are sent in hexadecimal and decoded by unhex_field() (MariaDB 10.5 can send them in Latin-1)
    code, tid, t = d["code"], d["id"], d["table"]
    fk = f"{code}_id"
    fields = [
        "t.*",
        "t.id AS tq_id",
        f"t.`{d['name_col']}` AS tq_name" if d["name_col"] else "NULL AS tq_name",
        "ty.name AS type_name" if d["types"] else "NULL AS type_name",
        "st.name AS status_name" if d["statuses"] else "NULL AS status_name",
    ]

    # sources: sorted by date added, TLP of the link otherwise default TLP of the source
    if d["sources"]:
        x = cols[d["sources"]]
        tlp = "COALESCE(x.tlp_id, s.default_tlp_id)" if "tlp_id" in x else "s.default_tlp_id"
        order = ", ".join(f"x.{c}" for c in ("created_at", "id") if c in x)
        fields.append(
            "(SELECT JSON_ARRAYAGG(JSON_OBJECT('name', HEX(CONVERT(s.name USING utf8mb4)), "
            "'value', HEX(CONVERT(s.name USING utf8mb4)), 'tlp', tl.name)"
            + (f" ORDER BY {order}" if order else "") + ")"
            f" FROM `{d['sources']}` x JOIN sources s ON s.id = x.source_id"
            f" LEFT JOIN tlp tl ON tl.id = {tlp}"
            f" WHERE x.{fk} = t.id" + alive(x, "x") + in_filter(d, "x") + ") AS sources")
    else:
        fields.append("NULL AS sources")

    # attributes: name + value (SOURCE_FILTER: only the values provided by one of its sources)
    if d["attributes"]:
        x = cols[d["attributes"]]
        attr_filter = ""
        if d.get("attr_sources"):
            attr_filter = (f" AND EXISTS (SELECT 1 FROM `{d['attr_sources']}` xs WHERE xs.{code}_attribute_id = x.id"
                           + in_filter(d, "xs") + alive(cols[d["attr_sources"]], "xs") + ")")
        fields.append(
            "(SELECT JSON_ARRAYAGG(JSON_OBJECT('name', HEX(CONVERT(a.name USING utf8mb4)), "
            "'value', HEX(CONVERT(x.value USING utf8mb4))))"
            f" FROM `{d['attributes']}` x JOIN attributes a ON a.id = x.attribute_id"
            f" WHERE x.{fk} = t.id" + alive(x, "x") + attr_filter + ") AS attributes")
    else:
        fields.append("NULL AS attributes")

    # SOURCE_FILTER: TLP of the attribute values kept
    if d.get("attr_sources") and "tlp_id" in cols[d["attr_sources"]]:
        fields.append(
            "(SELECT JSON_ARRAYAGG(tl.name)"
            f" FROM `{d['attributes']}` x JOIN `{d['attr_sources']}` xs ON xs.{code}_attribute_id = x.id"
            " JOIN sources s ON s.id = xs.source_id"
            " LEFT JOIN tlp tl ON tl.id = COALESCE(xs.tlp_id, s.default_tlp_id)"
            f" WHERE x.{fk} = t.id" + alive(cols[d["attributes"]], "x") + alive(cols[d["attr_sources"]], "xs")
            + in_filter(d, "xs") + ") AS content_tlps")

    # descriptions: texts, the main description (primary column) first, then by date added
    if d["descriptions"]:
        x = cols[d["descriptions"]]
        keys = (["x.`primary` DESC"] if "primary" in x else []) + [f"x.{c}" for c in ("created_at", "id") if c in x]
        order = ", ".join(keys)
        fields.append(
            f"(SELECT JSON_ARRAYAGG(HEX(CONVERT(x.`{d['text_col']}` USING utf8mb4))"
            + (f" ORDER BY {order}" if order else "") + ")"
            f" FROM `{d['descriptions']}` x"
            f" WHERE x.{fk} = t.id" + alive(x, "x") + in_filter(d, "x") + ") AS descriptions")
    else:
        fields.append("NULL AS descriptions")

    # tags: object_type_id = id of the type in object_definitions
    fields.append(
        "(SELECT JSON_ARRAYAGG(HEX(CONVERT(tg.name USING utf8mb4))) FROM tagged_objects tob JOIN tags tg ON tg.id = tob.tag_id"
        f" WHERE tob.object_type_id = {tid} AND tob.object_id = t.id) AS tags")

    # links: both directions, type (object_definitions code) + ThreatQ id of the linked object
    fields.append(
        "(SELECT JSON_ARRAYAGG(JSON_OBJECT('type', od.code, 'id', ol.dest_object_id))"
        " FROM object_links ol JOIN object_definitions od ON od.id = ol.dest_object_type_id"
        f" WHERE ol.src_object_type_id = {tid} AND ol.src_object_id = t.id AND ol.deleted_at IS NULL) AS links_out")
    fields.append(
        "(SELECT JSON_ARRAYAGG(JSON_OBJECT('type', od.code, 'id', ol.src_object_id))"
        " FROM object_links ol JOIN object_definitions od ON od.id = ol.src_object_type_id"
        f" WHERE ol.dest_object_type_id = {tid} AND ol.dest_object_id = t.id AND ol.deleted_at IS NULL) AS links_in")

    sql = "SELECT\n  " + ",\n  ".join(fields) + f"\nFROM `{t}` t"
    if d["types"]:
        sql += f"\nLEFT JOIN `{d['types']}` ty ON ty.id = t.type_id"
    if d["statuses"]:
        sql += f"\nLEFT JOIN `{d['statuses']}` st ON st.id = t.status_id"
    sql += f"\nWHERE t.id > {int(after_id)}" + scope(d)
    # ORDER BY t.id: stable order from one export to the next, required for resuming at ingestion
    sql += "\nORDER BY t.id"
    if TEST_LIMIT:
        sql += f" LIMIT {int(TEST_LIMIT)}"
    return sql


def stream(d, skipped):
    """Reads the objects of a type one by one. An unreadable object is logged and skipped, the read resumes after it."""
    global conn
    last_id = 0
    while True:
        executed = False
        try:
            with conn.cursor(pymysql.cursors.SSDictCursor) as c:
                c.execute(build_sql(d, last_id))
                executed = True
                for row in c:
                    last_id = row["tq_id"]
                    yield row
            return
        except Exception as e:
            if not executed:
                raise
            conn = reconnect(conn)
            with conn.cursor() as c:
                c.execute(f"SELECT MIN(t.id) FROM `{d['table']}` t WHERE t.id > %s" + scope(d), [last_id])
                failed = c.fetchone()[0]
            if failed is None:
                log(f"[ERROR] {d['code']}: read error after ThreatQ id {last_id}: {type(e).__name__}: {e}")
                return
            log(f"[ERROR] {d['code']} {failed}: object skipped (read error {type(e).__name__}: {e})")
            skipped.append(failed)
            last_id = failed


# Log file: copy of the terminal output

class Tee:
    """Writes to the log file, then to the terminal."""

    def __init__(self, stream, logfile):
        self.stream = stream
        self.logfile = logfile

    def write(self, data):
        self.logfile.write(data)
        return self.stream.write(data)

    def flush(self):
        self.logfile.flush()
        self.stream.flush()

    def __getattr__(self, name):
        return getattr(self.stream, name)


def start_log_file():
    """Copies the terminal output to a new log file in OUTPUT_DIR. Returns its path."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    name = os.path.splitext(os.path.basename(__file__))[0]
    path = os.path.join(OUTPUT_DIR, name + "_" + time.strftime("%Y%m%d_%H%M%S") + ".log")
    logfile = open(path, "w", encoding="utf-8", buffering=1)
    sys.stdout, sys.stderr = Tee(sys.stdout, logfile), Tee(sys.stderr, logfile)
    return path


LOG_FILE = start_log_file() if LOG_TO_FILE else None
if LOG_FILE:
    log("[INFO] Log file: " + LOG_FILE)

conn = pymysql.connect(**DB)

# 0. Tables and columns of the database (tables only, views are not read)
with conn.cursor() as c:
    c.execute("SELECT TABLE_NAME FROM information_schema.TABLES "
              "WHERE TABLE_SCHEMA = %s AND TABLE_TYPE IN ('BASE TABLE', 'SYSTEM VERSIONED')", [DB["database"]])
    base_tables = [r[0] for r in c.fetchall()]
    c.execute(
        "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA = %s AND TABLE_NAME IN (" + ",".join(["%s"] * len(base_tables)) + ")",
        [DB["database"]] + base_tables,
    )
    cols = {}
    for t, col in c.fetchall():
        cols.setdefault(t, set()).add(col)

missing = [f"{t}.{col}" for t, cl in REQUIRED.items() for col in cl if col not in cols.get(t, set())]
if missing:
    stop("Missing columns: " + ", ".join(missing) + ". Fix the script before running again.")
log("[INFO] Common columns checked: OK")

# SOURCE_FILTER: source names -> ids (a name not found stops the script)
filter_ids = {}
filter_names = {}
for code, names in SOURCE_FILTER.items():
    names = [str(x) for x in names if str(x).strip()]
    if not names:
        continue
    with conn.cursor() as c:
        c.execute("SELECT id, name FROM sources WHERE name IN (" + ",".join(["%s"] * len(names)) + ")", names)
        found = [(int(i), str(nm)) for i, nm in c.fetchall()]
    lost = [x for x in names if x.lower() not in {nm.lower() for _, nm in found}]
    if lost:
        stop(f"SOURCE_FILTER {code}: sources not found in the sources table: " + ", ".join(lost))
    filter_ids[code] = sorted(i for i, _ in found)
    filter_names[code] = sorted(set(nm for _, nm in found))
    log(f"[INFO] Source filter {code}: " + ", ".join(f"{nm} (id {i})" for i, nm in sorted(found)))

# 1. Object types and export plan
with conn.cursor() as c:
    c.execute("SELECT id, code FROM object_definitions ORDER BY id")
    defs = [(int(i), str(code)) for i, code in c.fetchall()]

plan = []
for type_id, code in defs:
    d = {"id": type_id, "code": code, "table": find_table(code), "count": None, "file": "", "found": ""}
    if d["table"]:
        main = cols[d["table"]]
        d["attributes"] = child(code, "attributes", {"attribute_id", "value"})
        d["sources"] = child(code, "sources", {"source_id"})
        d["descriptions"] = child(code, "descriptions", set())
        d["text_col"] = next((x for x in TEXT_COLUMNS if d["descriptions"] and x in cols[d["descriptions"]]), None)
        if not d["text_col"]:
            d["descriptions"] = None
        d["types"] = lookup(code, "types", "type_id", main)
        d["statuses"] = lookup(code, "statuses", "status_id", main)
        d["name_col"] = next((x for x in NAME_COLUMNS if x in main), None)
        # SOURCE_FILTER: content whose source is unknown (attributes or descriptions without source table) is not exported
        d["filter"] = filter_ids.get(code) if d["sources"] else None
        d["attr_sources"] = None
        if d["filter"]:
            d["attr_sources"] = attribute_sources(code, d["attributes"])
            if not d["attr_sources"]:
                d["attributes"] = None
            if d["descriptions"] and "source_id" not in cols[d["descriptions"]]:
                d["descriptions"] = None
        with conn.cursor() as c:
            c.execute(f"SELECT COUNT(*) FROM `{d['table']}` t WHERE 1 = 1" + scope(d))
            d["count"] = c.fetchone()[0]
        d["file"] = os.path.join(JSON_DIR, f"{FILE_PREFIX}_{FILE_NAMES.get(code, d['table'])}.jsonl")
        d["found"] = " ".join(label for label, k in (("attributes", "attributes"), ("sources", "sources"),
                                                     ("descriptions", "descriptions"), ("type", "types"),
                                                     ("status", "statuses")) if d[k])
        if d["filter"]:
            d["found"] += " | only sources: " + ", ".join(filter_names[code])
        conflict = sorted(main & ADDED)
    if code in EXCLUDE:
        d["action"] = "excluded"
    elif ONLY and code not in ONLY:
        d["action"] = "not in ONLY"
    elif not d["table"]:
        d["action"] = "no table"
    elif code in filter_ids and not d["sources"]:
        d["action"] = f"BLOCKED (SOURCE_FILTER: no {code}_sources table)"
    elif d["count"] == 0:
        d["action"] = "empty (no file)"
    elif conflict:
        d["action"] = "BLOCKED (conflicting column: " + ", ".join(conflict) + ")"
    else:
        d["action"] = "export"
    plan.append(d)

log("[INFO] Plan (id, object_definitions code, ThreatQ table, non-deleted objects, action, file, related tables found):")
for d in plan:
    count = "" if d["count"] is None else d["count"]
    line = f"  {d['id']:>3}  {d['code']:<24} {d['table'] or '-':<26} {count:>9}  {d['action']}"
    if d["action"] == "export":
        line += f"  -> {d['file']}  [{d['found'] or 'none'}]"
    log(("[WARNING]" if d["action"].startswith("BLOCKED") else "[INFO]") + line)

# Configuration checks: an unknown code is probably a typo
codes = {code for _, code in defs}
for label, keys in (("EXCLUDE", EXCLUDE), ("ONLY", ONLY), ("FILE_NAMES", FILE_NAMES), ("LINK_NAMES", LINK_NAMES),
                    ("SOURCE_FILTER", SOURCE_FILTER)):
    unknown = sorted(set(keys) - codes)
    if unknown:
        log(f"[WARNING] {label}: codes missing from object_definitions: " + ", ".join(unknown))
files = Counter(d["file"] for d in plan if d["action"] == "export")
doubles = [f for f, k in files.items() if k > 1]
if doubles:
    stop("Several types would write the same file: " + ", ".join(doubles) + " (fix FILE_NAMES)")

if DRY_RUN:
    conn.close()
    log("[INFO] --dry-run: nothing is exported. Check the plan, then run again without --dry-run.")
    sys.exit(0)

# 2. Session settings: no 1 MB limit on JSON_ARRAYAGG, no timeout on a long read
with conn.cursor() as c:
    c.execute("SET SESSION group_concat_max_len = 4294967295")
    c.execute("SET SESSION net_write_timeout = 3600")

# Names of the LINK_NAMES type objects, by ThreatQ id: {code: {id: name}}
link_names = {}
for d in plan:
    if d["code"] not in LINK_NAMES:
        continue
    if not d["table"] or not d.get("name_col"):
        log(f"[WARNING] LINK_NAMES: no table or name column for {d['code']}, links left without name")
        continue
    with conn.cursor() as c:
        c.execute(f"SELECT t.id, t.`{d['name_col']}` FROM `{d['table']}` t WHERE 1 = 1" + alive(cols[d['table']], "t"))
        link_names[d["code"]] = {int(i): conv(v) for i, v in c.fetchall() if v is not None}
    log(f"[INFO] Names loaded for links: {len(link_names[d['code']])} {d['code']} ({d['table']}.{d['name_col']})")

# 3. Export: 1 file per type, 1 JSON line per object
os.makedirs(JSON_DIR, exist_ok=True)
summary = []
total_bad = 0
total_skipped = 0
for d in plan:
    if d["action"] != "export":
        continue
    log(f"[INFO] === {d['code']} ({d['table']}) -> {d['file']}: {d['count']} non-deleted objects")
    n = bad = with_src = with_attr = with_desc = with_links = with_tlp_attr = 0
    named = Counter()
    unnamed = Counter()
    linked = Counter()
    statuses = Counter()
    types = Counter()
    skipped = []
    started = time.time()
    with open(d["file"], "w", encoding="utf-8") as f:
        for row in stream(d, skipped):
            # MariaDB returns JSON_ARRAYAGG as text (or NULL if no row)
            for k in ("sources", "attributes", "descriptions", "tags", "links_out", "links_in") + (
                    ("content_tlps",) if "content_tlps" in row else ()):
                try:
                    row[k] = unhex_field(k, json.loads(row[k]) if row[k] else [])
                except (TypeError, ValueError, AttributeError) as e:
                    log(f"[WARNING] {d['code']} {row['tq_id']}: field {k} unreadable, left empty ({e})")
                    row[k] = []
                    bad += 1
            # Links from both directions gathered, without duplicates
            seen = set()
            links = []
            for link in row.pop("links_out") + row.pop("links_in"):
                key = (link.get("type"), link.get("id"))
                if key not in seen:
                    seen.add(key)
                    links.append(link)
            # Name added to the links to LINK_NAMES types (missing if the linked object is not found or deleted)
            for link in links:
                names = link_names.get(link.get("type"))
                if names is not None:
                    name = names.get(link.get("id"))
                    if name:
                        link["name"] = name
                        named[link["type"]] += 1
                    else:
                        unnamed[link["type"]] += 1
            row["links"] = links
            row["tq_type"] = d["code"]
            # TLP: the most restrictive of the sources (and of the attribute values kept)
            tlps = [s["tlp"] for s in row["sources"] if s.get("tlp")]
            tlps += [x for x in (row.pop("content_tlps", None) or []) if x]
            row["tlp"] = max(tlps, key=lambda x: TLP_RANK.get(str(x).upper(), 0)) if tlps else None
            # TLP attribute (takes precedence at ingestion)
            tlp_attr = [a["value"] for a in row["attributes"] if a.get("name") == "TLP" and a.get("value")]
            row["tlp_attribute"] = max(tlp_attr, key=lambda x: TLP_RANK.get(str(x).upper(), 0)) if tlp_attr else None
            f.write(json.dumps(row, default=conv, ensure_ascii=False) + "\n")
            n += 1
            with_src += bool(row["sources"])
            with_attr += bool(row["attributes"])
            with_desc += bool(row["descriptions"])
            with_links += bool(links)
            with_tlp_attr += bool(row["tlp_attribute"])
            linked.update(str(link.get("type")) for link in links)
            statuses[row["status_name"]] += 1
            types[row["type_name"]] += 1
            if n % 100000 == 0:
                log(f"[INFO] {n} / {d['count']} objects" + progress(n, d["count"] - n, started, "objects"))

    # Summary of the type
    log(f"[INFO] Export done: {n} objects in {d['file']}")
    if not TEST_LIMIT:
        if n == d["count"]:
            log("[INFO] Check: OK")
        else:
            log(f"[WARNING] Check: MISMATCH (expected {d['count']})")
    if bad:
        log(f"[WARNING] {bad} unreadable fields, see the [WARNING] lines above")
    if skipped:
        log(f"[ERROR] {len(skipped)} objects skipped, ThreatQ ids: " + ", ".join(str(i) for i in skipped))
    log(f"[INFO] With sources: {with_src} | attributes: {with_attr} | descriptions: {with_desc} | "
        f"links: {with_links} | TLP attribute: {with_tlp_attr}")
    if d["types"]:
        log("[INFO] Breakdown by type: " + ", ".join(f"{k} {v}" for v, k in types.most_common()))
    if d["statuses"]:
        log("[INFO] Breakdown by status: " + ", ".join(f"{k} {v}" for v, k in statuses.most_common()))
    log("[INFO] Links by linked object type: "
        + (", ".join(f"{v} {k}" for v, k in linked.most_common()) or "none"))
    for code in sorted(set(named) | set(unnamed)):
        log(f"[INFO] Links {code} with name: {named[code]} | without name: {unnamed[code]}")
    summary.append((d["code"], d["file"], n, d["count"]))
    total_bad += bad
    total_skipped += len(skipped)

conn.close()

# 4. Global summary
log("[INFO] Global summary:")
for code, file, n, expected in summary:
    state = "test" if TEST_LIMIT else ("OK" if n == expected else f"MISMATCH (expected {expected})")
    log(("[WARNING]" if state.startswith("MISMATCH") else "[INFO]") + f"   {code:<24} {n:>9}  {state:<10} {file}")
if TEST_LIMIT:
    log("[INFO] TEST export: run without --test-limit for the full export")
if total_bad:
    log(f"[WARNING] {total_bad} unreadable fields in total")
if total_skipped:
    log(f"[ERROR] {total_skipped} objects skipped in total, see the [ERROR] lines of each type")
