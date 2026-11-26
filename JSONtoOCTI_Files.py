#!/usr/bin/env python3
# Ingests the ThreatQ attachments into OpenCTI, from JSON/<FILE_PREFIX>_files.jsonl (TQtoJSON_Objects.py).
# For each line: the file is read from FILES_DIR, checked (size, hash), then attached to a new report
# (1 report per file, under its original name).
# DRY_RUN = True: files checked and reports built, nothing sent. Deterministic IDs: a rerun creates no duplicate.
# Resume after a crash: START_LINE = last "Line N" displayed.
#
# Run: python3 JSONtoOCTI_Files.py (output also written to OUTPUTS/)
# Requirements: pip install "pycti==<exact instance version>" stix2 python-dateutil

import hashlib
import json
import logging
import os
import sys
import time
from collections import Counter
from datetime import timezone
from urllib.parse import urlparse

import stix2
from dateutil.parser import parse
from pycti import Identity, OpenCTIApiClient, OpenCTIConnector, Report

# Mode: True = files checked and reports built, nothing sent. False = import
DRY_RUN = True

# OpenCTI connection (same values in the 3 JSONtoOCTI_*.py scripts)
# author_name: organization name, used as
#   - author (created_by) of the reports created for the files
#   - name of the connector in OpenCTI: "<author_name> ThreatQ Import"
# Same value in the 3 JSONtoOCTI_*.py scripts: all the imported objects share one author and one connector
author_name = "CHANGEME"
url = "CHANGEME"
token = "CHANGEME"           # API token of a dedicated user
connector_id = "CHANGEME"    # unique UUID: python3 -c "import uuid; print(uuid.uuid4())"

# Files and folders (run from the project folder)
FILE_PREFIX = "CHANGEME"     # same value in all the scripts
JSON_DIR = "JSON"            # JSON Lines files
OUTPUT_DIR = "OUTPUTS"       # log of each run, created if missing
LOG_TO_FILE = True           # False: no log file
FILES_JSONL = os.path.join(JSON_DIR, FILE_PREFIX + "_files.jsonl")
# Full path of the copy of the ThreatQ attachment storage, prefixed to the "path" column of each file
# e.g. "/var/log/threatq" -> /var/log/threatq/5/c/62c3ce0f08db7de4f2441cc67b68b1
FILES_DIR = "CHANGEME"

START_LINE = 0               # resume after a crash: last "Line N" displayed

REPORT_NAME_FIELD = "title" # report name: "title" or "name" (file name), the other one if empty
NO_TRIGGER_IMPORT = True    # True: the file is only stored on the report
                            # False: OpenCTI also sends it to the active import connectors (content extraction)
TLP_OVERRIDE = {}           # {tq_id: "AMBER"}: manual TLP of a file, wins over the others

# MIME type by ThreatQ content_type_id (table content_types), DEFAULT_MIME if unknown
CONTENT_TYPES = {1: "application/pdf"}
DEFAULT_MIME = "application/octet-stream"

CHECK_SIZE = True         # size of the file = "file_size" column
CHECK_HASH = True         # hash of the file = "hash" column (MD5, SHA-1 or SHA-256)
HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}

WAIT_REPORT = 300          # max seconds waiting for the report before attaching the file
MAX_RETRIES = 8            # attempts per upload on error (504, network drop...)
RETRY_WAIT = 30            # wait in seconds: 30, 60, 90... (capped at 300)
MAX_REFS = 20              # maximum number of "Reference" external references (URL) per report
DEFAULT_CONFIDENCE = 50
DATE_FMT = "%Y-%m-%dT%H:%M:%SZ"

# ThreatQ attributes -> labels "prefix:value" (None = no prefix), same list as JSONtoOCTI_Objects.py
LABEL_ATTRIBUTES = {
    "Malware Category": "malware-category",
    "Category": "category",
    "Tactic": "tactic",
    "Threat Type": "threat-type",
    "Target Sector": "target-sector",
    "Target Geography": "target-geography",
    "Target OS": "target-os",
    "Label": None,
    "Malware Family": None,
    "Bot Name": None,
    "Origin": "origin",
    "Language": "language",
    "Context": "context",
}
# Also read: "Reference" (URL external references) and "TLP". Other attributes are ignored.

# ThreatQ TLP -> STIX marking, DEFAULT_TLP if missing
# Priority: TLP_OVERRIDE, then the TLP attribute of the file, then the TLP of the sources
# TLP:AMBER+STRICT is not in stix2: OpenCTI static marking, fixed ID
TLP_AMBER_STRICT = stix2.MarkingDefinition(
    id="marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",
    definition_type="statement",
    definition={"statement": "custom"},
    custom_properties={"x_opencti_definition_type": "TLP", "x_opencti_definition": "TLP:AMBER+STRICT"},
)
TLP = {
    "WHITE": stix2.TLP_WHITE,
    "CLEAR": stix2.TLP_WHITE,
    "GREEN": stix2.TLP_GREEN,
    "AMBER": stix2.TLP_AMBER,
    "AMBER+STRICT": TLP_AMBER_STRICT,
    "RED": stix2.TLP_RED,
}
DEFAULT_TLP = stix2.TLP_GREEN
TLP_NAMES = {stix2.TLP_WHITE.id: "CLEAR", stix2.TLP_GREEN.id: "GREEN",
             stix2.TLP_AMBER.id: "AMBER", TLP_AMBER_STRICT.id: "AMBER+STRICT",
             stix2.TLP_RED.id: "RED"}

# Utilities
def log(msg):
    print(time.strftime("%H:%M:%S") + "  " + msg, flush=True)


# Copy of the terminal output (stdout and stderr) in <OUTPUT_DIR>/<script name>_<YYYYMMDD_HHMMSS>.log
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
    """Copies stdout and stderr to a new log file in OUTPUT_DIR (created if missing). Returns its path."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    name = os.path.splitext(os.path.basename(__file__))[0]
    path = os.path.join(OUTPUT_DIR, name + "_" + time.strftime("%Y%m%d_%H%M%S") + ".log")
    logfile = open(path, "w", encoding="utf-8", buffering=1)
    out, err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = Tee(out, logfile), Tee(err, logfile)
    # Log handlers already created (pycti) keep the old streams: redirected to the copies too
    loggers = [logging.getLogger()] + [x for x in logging.Logger.manager.loggerDict.values()
                                       if isinstance(x, logging.Logger)]
    for lg in loggers:
        for h in lg.handlers:
            if type(h) is logging.StreamHandler and h.stream in (out, err):
                h.stream = sys.stdout if h.stream is out else sys.stderr
    return path

LOG_FILE = start_log_file() if LOG_TO_FILE else None
if LOG_FILE:
    log("Log file: " + LOG_FILE)

stats = Counter()   # counters displayed in the final summary
sent_by_type = Counter()   # objects sent, by type

AUTHOR = stix2.Identity(
    id=Identity.generate_id(author_name, "organization"),
    name=author_name,
    identity_class="organization",
)

def to_utc(value):
    """ThreatQ date -> UTC datetime without time zone."""
    d = parse(str(value))
    if d.tzinfo is not None:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d

def fmt(d):
    return d.strftime(DATE_FMT)

def file_path(row):
    """Full path of the file on disk: FILES_DIR + relative ThreatQ path (a leading "/" is removed)."""
    rel = str(row.get("path") or "").strip().lstrip("/")
    if not rel:
        raise ValueError("empty path column")
    return os.path.join(FILES_DIR, rel)

def integrity_error(row, data):
    """Size and hash check of the file read on disk. Returns the problem found, or None if the file is intact."""
    if CHECK_SIZE and row.get("file_size") is not None and len(data) != int(row["file_size"]):
        return f"size {len(data)} bytes, expected {row['file_size']}"
    if CHECK_HASH:
        expected = str(row.get("hash") or "").strip().lower()
        algo = HASH_ALGOS.get(len(expected))
        if not algo:
            stats["files without a recognized hash (hash not checked)"] += 1
            return None
        computed = hashlib.new(algo, data).hexdigest()
        if computed != expected:
            return f"{algo} {computed}, expected {expected}"
        stats[f"files with a valid hash ({algo})"] += 1
    return None

def mime_of(row):
    try:
        mime = CONTENT_TYPES.get(int(row.get("content_type_id")))
    except (TypeError, ValueError):
        mime = None
    if not mime:
        stats[f"files with an unknown content_type_id (sent as {DEFAULT_MIME})"] += 1
        return DEFAULT_MIME
    return mime

def marking_of(row):
    """TLP of the report: TLP_OVERRIDE, else the TLP attribute of the file, else the TLP of the sources."""
    override = TLP_OVERRIDE.get(row.get("tq_id"))
    if override:
        if str(override).upper() not in TLP:
            raise ValueError(f"unknown TLP in TLP_OVERRIDE: {override}")
        stats["files with a manual TLP (TLP_OVERRIDE)"] += 1
        return TLP[str(override).upper()]
    src_marking = TLP.get(str(row.get("tlp") or "").strip().upper(), DEFAULT_TLP)
    return TLP.get(str(row.get("tlp_attribute") or "").strip().upper(), src_marking)

def report_name(row):
    """Report name: REPORT_NAME_FIELD column, else the other one ("title" / "name")."""
    keys = ("title", "name") if REPORT_NAME_FIELD == "title" else ("name", "title")
    for k in keys:
        v = str(row.get(k) or "").strip()
        if v:
            return v
    return ""

def build_report(row, marking):
    """Report of a file: author, dates, TLP, labels, external references, description, type of the file."""
    n = report_name(row)
    if not n:
        raise ValueError("no title and no name")
    created = to_utc(row["created_at"])
    modified = max(created, to_utc(row.get("updated_at") or row["created_at"]))

    labels = [str(t) for t in (row.get("tags") or []) if t]
    external_references = []
    for s in row.get("sources") or []:
        if not s.get("name"):
            continue
        if s.get("value") is not None:
            external_references.append(stix2.ExternalReference(source_name=s["name"], external_id=str(s["value"])))
        else:
            external_references.append(stix2.ExternalReference(source_name=s["name"]))

    ref_urls = set()
    for a in row.get("attributes") or []:
        name = a.get("name")
        val = a.get("value")
        if val is None or str(val).strip() == "":
            continue
        val = str(val).strip()
        if name in LABEL_ATTRIBUTES:
            prefix = LABEL_ATTRIBUTES[name]
            label = f"{prefix}:{val}" if prefix else val
            if label not in labels:
                labels.append(label)
        elif (
            name == "Reference"
            and val.lower().startswith(("http://", "https://"))
            and val not in ref_urls
            and len(ref_urls) < MAX_REFS
        ):
            ref_urls.add(val)
            external_references.append(
                stix2.ExternalReference(source_name=urlparse(val).netloc or "Reference", url=val)
            )

    # Descriptions: the main one first (export order), separated by an empty line
    descs = [str(d).strip() for d in (row.get("descriptions") or []) if d and str(d).strip()]

    if row.get("links"):
        stats["files with ThreatQ links (links not used)"] += 1

    kwargs = dict(
        id=Report.generate_id(n, fmt(created)),
        name=n,
        published=fmt(created),
        report_types=[row.get("type_name") or "threat-report"],
        object_refs=[AUTHOR.id],  # no linked object: the author is the only object (STIX requires at least 1)
        created_by_ref=AUTHOR.id,
        created=fmt(created),
        modified=fmt(modified),
        object_marking_refs=[marking.id],
        confidence=DEFAULT_CONFIDENCE,
    )
    if labels:
        kwargs["labels"] = labels
    if external_references:
        kwargs["external_references"] = external_references
    if descs:
        kwargs["description"] = "\n\n".join(descs)
    return stix2.Report(**kwargs)

# 0. Configuration checks
if not os.path.exists(FILES_JSONL):
    sys.exit(f"[STOP] {FILES_JSONL} not found: run TQtoJSON_Objects.py")
if not os.path.isdir(FILES_DIR):
    sys.exit(f"[STOP] FILES_DIR not found: {FILES_DIR} (folder holding the copy of the ThreatQ file storage)")
log("[INFO] Mode " + ("DRY_RUN (nothing sent)" if DRY_RUN else "IMPORT") + f", files read from {FILES_DIR}")

# 1. Connection to OpenCTI and connector registration (not in DRY_RUN)
client = None
if not DRY_RUN:
    client = OpenCTIApiClient(url=url, token=token, ssl_verify=True)
    if not hasattr(client, "send_bundle_to_api") or not hasattr(client.stix_domain_object, "add_file"):
        sys.exit("[FATAL] This pycti version lacks send_bundle_to_api or add_file: install the exact instance version.")
    connector = OpenCTIConnector(
        connector_id=connector_id,
        connector_name=author_name + " ThreatQ Import",
        connector_type="EXTERNAL_IMPORT",
        scope="threatq",
        auto=False,
        only_contextual=False,
        playbook_compatible=False,
        auto_update=False,
        enrichment_resolution="none",
    )
    client.connector.register(connector)

def with_retry(action, fn):
    """Runs fn, retries on error (504, network drop...). A resend creates no duplicate."""
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            return fn()
        except Exception as e:
            if attempt == MAX_RETRIES:
                raise RuntimeError(
                    f"{action} failed after {MAX_RETRIES} attempts. "
                    "Resume with START_LINE = last 'Line N' displayed."
                ) from e
            wait = min(RETRY_WAIT * attempt, 300)
            msg = " ".join(str(e).split())[:120]
            log(f"[WARN] {action} failed (attempt {attempt}/{MAX_RETRIES}): {msg} -> new attempt in {wait} s")
            time.sleep(wait)

def wait_for_report(standard_id):
    """Waits until the worker has created the report, returns its OpenCTI ID."""
    deadline = time.time() + WAIT_REPORT
    while True:
        try:
            found = client.report.read(id=standard_id)
        except Exception:
            found = None
        if found:
            return found["id"]
        if time.time() > deadline:
            raise RuntimeError(f"report {standard_id} still not created after {WAIT_REPORT} s "
                               "(check the worker logs and the connector queue, then resume with START_LINE)")
        time.sleep(5)

# 2. Main loop: 1 line = 1 file = 1 report
with open(FILES_JSONL, "rb") as fb:
    total_lines = sum(1 for _ in fb)
log(f"[INFO] {total_lines} lines in {FILES_JSONL}, starting at line {START_LINE}")

done = missing = rejected = errors = 0
with open(FILES_JSONL, "r", encoding="utf-8") as f:
    for line_no, line in enumerate(f):
        if line_no < START_LINE:
            continue
        line = line.strip()
        if not line:
            continue
        log(f"[INFO] Line {line_no} / {total_lines}")
        try:
            row = json.loads(line)
            p = file_path(row)
            if not os.path.isfile(p):
                missing += 1
                log(f"[ERROR] Line {line_no}: file not found on disk: {p} ({row.get('name')})")
                continue
            with open(p, "rb") as fh:
                data = fh.read()
            problem = integrity_error(row, data)
            if problem:
                rejected += 1
                log(f"[ERROR] Line {line_no}: integrity check failed for {p}: {problem}, file not sent")
                continue
            marking = marking_of(row)
            report = build_report(row, marking)
            file_name = str(row.get("name") or "").strip() or os.path.basename(p)
            mime = mime_of(row)
            log(f"[INFO]   {file_name} ({len(data)} bytes, {mime}) -> report \"{report.name}\", "
                f"TLP {TLP_NAMES.get(marking.id, marking.id)}")
            if DRY_RUN:
                done += 1
                continue
            bundle = stix2.Bundle(objects=[AUTHOR, report], allow_custom=True).serialize()
            with_retry("Report upload", lambda: client.send_bundle_to_api(connector_id=connector_id, bundle=bundle))
            sent_by_type["report"] += 1
            sent_by_type[f"identity (author {author_name})"] += 1
            internal_id = wait_for_report(report.id)
            with_retry("File upload", lambda: client.stix_domain_object.add_file(
                id=internal_id,
                file_name=file_name,
                data=data,
                mime_type=mime,
                no_trigger_import=NO_TRIGGER_IMPORT,
            ))
            done += 1
            sent_by_type["file attached to its report (not a STIX object)"] += 1
            log(f"[INFO]   file attached to report {internal_id}")
        except Exception as e:
            errors += 1
            log(f"[ERROR] Line {line_no} ignored: {e}")

# 3. Summary
log("[INFO] Summary" + (" (DRY_RUN: nothing was sent)" if DRY_RUN else ""))
log(f"[INFO]   {done} files " + ("checked and ready (not sent)" if DRY_RUN else "attached to their report"))
log(f"[INFO]   {missing} files not found on disk")
log(f"[INFO]   {rejected} files rejected by the integrity check")
log(f"[INFO]   {errors} lines in error")
if sent_by_type:
    log("[INFO] Sent by type (1 bundle per file: the report and its author):")
    for k, v in sent_by_type.most_common():
        log(f"[INFO]   {v:>9}  {k}")
for k in sorted(stats):
    log(f"[INFO] {k} : {stats[k]}")
