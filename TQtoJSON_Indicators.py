#!/usr/bin/env python3
# Exports the ThreatQ indicators (MariaDB) to JSON Lines, read by JSONtoOCTI_Indicators.py.
# 1 line = 1 non-deleted indicator, with its type, status, score, sources, attributes, tags, adversaries and malwares.
# An unreadable indicator is logged and skipped, the export goes on.
# Settings (database, prefix, folders, source filter): config.py. Run options: on the command line (--help).
# Output lines: HH:MM:SS  [INFO|WARNING|ERROR|STOP]  message.
#
# Run: python3 TQtoJSON_Indicators.py [--expired] [--test-limit N] (output also written to OUTPUTS/)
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


# Run options (python3 TQtoJSON_Indicators.py --help), read first: --help needs neither config.py nor PyMySQL
parser = argparse.ArgumentParser(description="Exports the ThreatQ indicators to JSON Lines.")
parser.add_argument("--expired", action="store_true",
                    help="export the Expired indicators only, to <FILE_PREFIX>_indicators_expired.jsonl "
                         "(default: the non-revoked indicators, to <FILE_PREFIX>_indicators.jsonl)")
parser.add_argument("--test-limit", type=int, default=0, metavar="N",
                    help="export the first N indicators only (test). Default 0 = everything")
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

TEST_LIMIT = args.test_limit        # 0 = full export, x = test limit
EXPORT_EXPIRED = args.expired       # True = Expired indicators only

# Source filter (config.py, "indicator" key): only the indicators having one of these ThreatQ sources are exported,
# with the content of these sources only. No "indicator" key = no filter
SOURCE_FILTER = getattr(config, "SOURCE_FILTER", {})
if not isinstance(SOURCE_FILTER, dict):
    stop('SOURCE_FILTER in config.py must be a dictionary, e.g. {"indicator": ["<ThreatQ source name>"]}')
SOURCE_FILTER = SOURCE_FILTER.get("indicator") or []
if isinstance(SOURCE_FILTER, str):
    SOURCE_FILTER = [SOURCE_FILTER]

# Output file
OUT = os.path.join(JSON_DIR, FILE_PREFIX + ("_indicators_expired.jsonl" if EXPORT_EXPIRED else "_indicators.jsonl"))

# TLP order: the most restrictive one is kept
TLP_RANK = {"CLEAR": 1, "WHITE": 1, "GREEN": 2, "AMBER": 3, "AMBER+STRICT": 4, "RED": 5}

# Columns used by the query (the script stops if one is missing)
REQUIRED = {
    "indicators": ["id", "value", "type_id", "status_id", "created_at", "updated_at", "expires_at", "deleted_at"],
    "indicator_sources": ["id", "indicator_id", "source_id", "tlp_id", "created_at", "deleted_at"],
    "sources": ["id", "name", "default_tlp_id"],
    "tlp": ["id", "name"],
    "indicator_attributes": ["indicator_id", "attribute_id", "value", "deleted_at"],
    "attributes": ["id", "name"],
    "indicator_types": ["id", "name"],
    "indicator_statuses": ["id", "name"],
    "indicator_scores": ["indicator_id", "generated_score", "manual_score"],
    "tagged_objects": ["tag_id", "object_id", "object_type_id"],
    "tags": ["id", "name"],
    "object_links": ["src_object_type_id", "src_object_id", "dest_object_type_id", "dest_object_id", "deleted_at"],
    "adversaries": ["id", "name", "deleted_at"],
    "malware": ["id", "value", "deleted_at"],
}

# Attributes holding a malware name (counted in the summary, labels at ingestion)
MALWARE_LABEL_ATTRS = ("Malware Family", "Bot Name")

# Notes on the query:
# - score: manual score first, otherwise generated score
# - sources: oldest first (the first one becomes the author at ingestion), TLP of the link otherwise of the source
# - object types (object_definitions): 1 = Indicator, 2 = Adversary, 16 = Malware
# - texts are sent in hexadecimal and decoded by the script (MariaDB 10.5 can send them in Latin-1 while announcing UTF-8)
# - /*...*/ markers are replaced by the script: status scope, SOURCE_FILTER, resume after an unreadable indicator
# - ORDER BY i.id: same order at each export, needed to resume the ingestion
SQL = """
SELECT
  i.id AS tq_id,
  i.value,
  ty.name AS type,
  st.name AS status,
  COALESCE(sc.manual_score, sc.generated_score) AS score,
  i.created_at,
  i.updated_at,
  i.expires_at,
  (SELECT JSON_ARRAYAGG(JSON_OBJECT('name', HEX(CONVERT(s.name USING utf8mb4)),
                                    'value', HEX(CONVERT(s.name USING utf8mb4)),
                                    'tlp', tl.name)
                        ORDER BY isr.created_at, isr.id)
     FROM indicator_sources isr
     JOIN sources s ON s.id = isr.source_id
     LEFT JOIN tlp tl ON tl.id = COALESCE(isr.tlp_id, s.default_tlp_id)
    WHERE isr.indicator_id = i.id
      AND isr.deleted_at IS NULL/*SRC_FILTER*/) AS sources,
  (SELECT JSON_ARRAYAGG(JSON_OBJECT('name', HEX(CONVERT(a.name USING utf8mb4)),
                                    'value', HEX(CONVERT(ia.value USING utf8mb4))))
     FROM indicator_attributes ia
     JOIN attributes a ON a.id = ia.attribute_id
    WHERE ia.indicator_id = i.id
      AND ia.deleted_at IS NULL/*ATTR_FILTER*/) AS attributes,
  (SELECT JSON_ARRAYAGG(HEX(CONVERT(tg.name USING utf8mb4)))
     FROM tagged_objects tob
     JOIN tags tg ON tg.id = tob.tag_id
    WHERE tob.object_type_id = 1
      AND tob.object_id = i.id) AS tags,
  (SELECT JSON_ARRAYAGG(HEX(CONVERT(adv.name USING utf8mb4)))
     FROM object_links ol
     JOIN adversaries adv ON adv.id = ol.dest_object_id
    WHERE ol.src_object_type_id = 1
      AND ol.dest_object_type_id = 2
      AND ol.src_object_id = i.id
      AND ol.deleted_at IS NULL
      AND adv.deleted_at IS NULL) AS adversaries,
  (SELECT JSON_ARRAYAGG(HEX(CONVERT(mw.value USING utf8mb4)))
     FROM object_links ol
     JOIN malware mw ON mw.id = ol.dest_object_id
    WHERE ol.src_object_type_id = 1
      AND ol.dest_object_type_id = 16
      AND ol.src_object_id = i.id
      AND ol.deleted_at IS NULL
      AND mw.deleted_at IS NULL) AS malwares/*CONTENT_TLPS*/
FROM indicators i
LEFT JOIN indicator_types ty ON ty.id = i.type_id
LEFT JOIN indicator_statuses st ON st.id = i.status_id
LEFT JOIN indicator_scores sc ON sc.indicator_id = i.id
WHERE i.deleted_at IS NULL
  /*STATUS_SCOPE*/
  /*AFTER_ID*/
ORDER BY i.id
"""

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
HEX_FIELDS = {"sources": ("name", "value"), "attributes": ("name", "value"),
              "tags": None, "adversaries": None, "malwares": None}


def unhex_field(k, items):
    """Decodes the hexadecimal texts of a gathered field (see HEX_FIELDS)."""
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


def stream(skipped):
    """Reads the indicators one by one. An unreadable indicator is logged and skipped, the read resumes after it."""
    global conn
    last_id = 0
    while True:
        executed = False
        try:
            with conn.cursor(pymysql.cursors.SSDictCursor) as c:
                c.execute(sql.replace("/*AFTER_ID*/", f"AND i.id > {int(last_id)}"))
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
                c.execute("SELECT MIN(i.id) FROM indicators i "
                          "LEFT JOIN indicator_statuses st ON st.id = i.status_id "
                          "WHERE i.deleted_at IS NULL " + SCOPE + " AND i.id > %s", [last_id])
                failed = c.fetchone()[0]
            if failed is None:
                log(f"[ERROR] read error after ThreatQ id {last_id}: {type(e).__name__}: {e}")
                return
            log(f"[ERROR] indicator {failed}: skipped (read error {type(e).__name__}: {e})")
            skipped.append(failed)
            last_id = failed


# Status scope (an indicator without status goes with the non-revoked ones)
if EXPORT_EXPIRED:
    STATUS_FILTER = "AND st.name = 'Expired'"
else:
    STATUS_FILTER = "AND (st.name IS NULL OR st.name <> 'Expired')"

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

# 0. Check that the columns used by the query exist
tables = list(REQUIRED)
with conn.cursor() as c:
    c.execute(
        "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA = %s AND TABLE_NAME IN (" + ",".join(["%s"] * len(tables)) + ")",
        [DB["database"]] + tables,
    )
    present = set((r[0], r[1]) for r in c.fetchall())
missing = [f"{t}.{col}" for t, cols in REQUIRED.items() for col in cols if (t, col) not in present]
if missing:
    stop("Missing columns: " + ", ".join(missing) + ". Fix the SQL query before running again.")
log("[INFO] Columns checked: OK")

# SOURCE_FILTER: source names -> ids, conditions added to the query
SCOPE = STATUS_FILTER
SQL_PARTS = {"/*SRC_FILTER*/": "", "/*ATTR_FILTER*/": "", "/*CONTENT_TLPS*/": ""}
names = [str(x) for x in SOURCE_FILTER if str(x).strip()]
if names:
    with conn.cursor() as c:
        c.execute("SELECT id, name FROM sources WHERE name IN (" + ",".join(["%s"] * len(names)) + ")", names)
        found = [(int(i), str(nm)) for i, nm in c.fetchall()]
        c.execute(
            "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s "
            "AND TABLE_NAME IN ('indicator_attributes', 'indicator_attribute_sources')", [DB["database"]])
        extra = set((r[0], r[1]) for r in c.fetchall())
    lost = [x for x in names if x.lower() not in {nm.lower() for _, nm in found}]
    if lost:
        stop("SOURCE_FILTER indicator: sources not found in the sources table: " + ", ".join(lost))
    if not {("indicator_attributes", "id"), ("indicator_attribute_sources", "indicator_attribute_id"),
            ("indicator_attribute_sources", "source_id")} <= extra:
        stop("SOURCE_FILTER indicator: no indicator_attribute_sources table (indicator_attribute_id, source_id): "
             "the source of the attribute values is unknown. Remove the \"indicator\" key from SOURCE_FILTER "
             "in config.py, or adapt the script.")
    ids = ",".join(str(i) for i, _ in sorted(found))
    xs_alive = " AND xs.deleted_at IS NULL" if ("indicator_attribute_sources", "deleted_at") in extra else ""
    SCOPE += (" AND EXISTS (SELECT 1 FROM indicator_sources fx WHERE fx.indicator_id = i.id"
              f" AND fx.source_id IN ({ids}) AND fx.deleted_at IS NULL)")
    SQL_PARTS["/*SRC_FILTER*/"] = f" AND isr.source_id IN ({ids})"
    SQL_PARTS["/*ATTR_FILTER*/"] = (" AND EXISTS (SELECT 1 FROM indicator_attribute_sources xs"
                                    f" WHERE xs.indicator_attribute_id = ia.id AND xs.source_id IN ({ids}){xs_alive})")
    # TLP of the attribute values kept
    if ("indicator_attribute_sources", "tlp_id") in extra:
        SQL_PARTS["/*CONTENT_TLPS*/"] = (
            ",\n  (SELECT JSON_ARRAYAGG(tl.name)"
            " FROM indicator_attributes ia JOIN indicator_attribute_sources xs ON xs.indicator_attribute_id = ia.id"
            " JOIN sources s ON s.id = xs.source_id"
            " LEFT JOIN tlp tl ON tl.id = COALESCE(xs.tlp_id, s.default_tlp_id)"
            f" WHERE ia.indicator_id = i.id AND ia.deleted_at IS NULL{xs_alive}"
            f" AND xs.source_id IN ({ids})) AS content_tlps")
    log("[INFO] Source filter indicator: " + ", ".join(f"{nm} (id {i})" for i, nm in sorted(found)))

# 1. Session settings: no 1 MB limit on JSON_ARRAYAGG, no timeout on a long read
with conn.cursor() as c:
    c.execute("SET SESSION group_concat_max_len = 4294967295")
    c.execute("SET SESSION net_write_timeout = 3600")

# 2. Reference count
with conn.cursor() as c:
    c.execute(
        "SELECT COUNT(*) FROM indicators i "
        "LEFT JOIN indicator_statuses st ON st.id = i.status_id "
        "WHERE i.deleted_at IS NULL " + SCOPE
    )
    expected = c.fetchone()[0]
sql = SQL.replace("/*STATUS_SCOPE*/", SCOPE)
for k, v in SQL_PARTS.items():
    sql = sql.replace(k, v)
sql += f" LIMIT {int(TEST_LIMIT)}" if TEST_LIMIT else ""
log("[INFO] Scope: " + ("Expired ONLY" if EXPORT_EXPIRED else "NON-revoked (Active, Indirect, Review)")
    + (" | only sources: " + ", ".join(names) if names else "") + " -> " + OUT)
log(f"[INFO] {expected} non-deleted indicators to export")

# 3. Export: 1 JSON line per indicator
os.makedirs(JSON_DIR, exist_ok=True)
n = 0
bad = 0
types = Counter()
statuses = Counter()
with_adv = 0
with_mw = 0
with_mw_attr = 0
with_tlp_attr = 0
skipped = []
started = time.time()
with open(OUT, "w", encoding="utf-8") as f:
    for row in stream(skipped):
        # MariaDB returns JSON_ARRAYAGG as text (or NULL if no row)
        for k in ("sources", "attributes", "tags", "adversaries", "malwares"):
            try:
                row[k] = unhex_field(k, json.loads(row[k]) if row[k] else [])
            except (TypeError, ValueError, AttributeError) as e:
                log(f"[WARNING] indicator {row['tq_id']}: field {k} unreadable, left empty ({e})")
                row[k] = []
                bad += 1
        # SOURCE_FILTER: TLP of the attribute values kept (field missing without filter)
        raw = row.pop("content_tlps", None)
        try:
            content_tlps = [x for x in json.loads(raw) if x] if raw else []
        except (TypeError, ValueError) as e:
            log(f"[WARNING] indicator {row['tq_id']}: field content_tlps unreadable, left empty ({e})")
            content_tlps = []
            bad += 1
        # TLP: the most restrictive of the sources (and of the attribute values kept)
        tlps = [s["tlp"] for s in row["sources"] if s.get("tlp")] + content_tlps
        row["tlp"] = max(tlps, key=lambda t: TLP_RANK.get(str(t).upper(), 0)) if tlps else None
        # TLP attribute (takes precedence at ingestion)
        tlp_attr = [a["value"] for a in row["attributes"] if a.get("name") == "TLP" and a.get("value")]
        row["tlp_attribute"] = max(tlp_attr, key=lambda t: TLP_RANK.get(str(t).upper(), 0)) if tlp_attr else None
        f.write(json.dumps(row, default=conv, ensure_ascii=False) + "\n")
        n += 1
        types[row["type"]] += 1
        statuses[row["status"]] += 1
        if row["adversaries"]:
            with_adv += 1
        if row["malwares"]:
            with_mw += 1
        if any(a.get("name") in MALWARE_LABEL_ATTRS and a.get("value") for a in row["attributes"]):
            with_mw_attr += 1
        if row["tlp_attribute"]:
            with_tlp_attr += 1
        if n % 100000 == 0:
            log(f"[INFO] {n} / {expected} indicators" + progress(n, expected - n, started, "indicators"))

conn.close()

# 4. Summary
log(f"[INFO] Export done: {n} indicators in {OUT}")
if TEST_LIMIT:
    log("[INFO] TEST export: run without --test-limit for the full export")
elif n == expected:
    log("[INFO] Check: OK")
else:
    log(f"[WARNING] Check: MISMATCH (expected {expected})")
if bad:
    log(f"[WARNING] {bad} unreadable fields, see the [WARNING] lines above")
if skipped:
    log(f"[ERROR] {len(skipped)} indicators skipped, ThreatQ ids: " + ", ".join(str(i) for i in skipped))

# Scope check: only Expired in one export, none in the other
out_of_scope = (n - statuses.get("Expired", 0)) if EXPORT_EXPIRED else statuses.get("Expired", 0)
if out_of_scope == 0:
    log("[INFO] Scope check: OK")
else:
    log(f"[WARNING] Scope check: MISMATCH ({out_of_scope} lines out of scope)")
log(f"[INFO] Indicators linked to at least 1 adversary: {with_adv}")
log(f"[INFO] Indicators linked to at least 1 malware object (malware table): {with_mw}")
log(f"[INFO] Indicators with Malware Family or Bot Name (future labels): {with_mw_attr}")
log(f"[INFO] Indicators with a TLP attribute: {with_tlp_attr}")
log("[INFO] Breakdown by status (see STATUS_POLICY in JSONtoOCTI_Indicators.py):")
for s, k in statuses.most_common():
    log(f"[INFO]   {k:>9}  {s}")
log("[INFO] Breakdown by type (to be reflected in TYPES / HASHES of JSONtoOCTI_Indicators.py):")
for t, k in types.most_common():
    log(f"[INFO]   {k:>9}  {t}")
