#!/usr/bin/env python3
# Ingests the ThreatQ attachments into OpenCTI, from JSON/<FILE_PREFIX>_files.jsonl (TQtoJSON_Objects.py).
# For each line: the file is read from FILES_DIR, checked (size, hash), then attached to a new report
# (1 report per file, under its original name).
# Mode: DRY_RUN in config.py (True as delivered = dry run: files checked and reports built, nothing sent).
# --import / --dry-run override it for one run.
# Deterministic IDs: a rerun creates no duplicate.
# Resume a run that stopped before the end: --start-line N, N = last "Line N" displayed.
# Settings (OpenCTI, prefix, folders): config.py. Run options: on the command line (--help).
# Output lines: HH:MM:SS  [INFO|WARNING|ERROR|STOP]  message.
#
# Run: python3 JSONtoOCTI_Files.py [--dry-run | --import] [--start-line N] [--no-check-size] [--no-check-hash]
#      (output also written to OUTPUTS/)
# Requirements: pip install "pycti==<exact instance version>" stix2 python-dateutil

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from functools import partial
from urllib.parse import urlparse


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


# Run options (python3 JSONtoOCTI_Files.py --help), read first: --help needs neither config.py nor pycti
parser = argparse.ArgumentParser(description="Ingests the ThreatQ attachments into OpenCTI.")
mode_group = parser.add_mutually_exclusive_group()
mode_group.add_argument("--dry-run", dest="dry_run", action="store_true",
                        help="dry run for this run: check the files and build the reports, send nothing. "
                             "The mode is normally set by DRY_RUN in config.py (True as delivered): this option "
                             "overrides it")
mode_group.add_argument("--import", dest="dry_run", action="store_false",
                        help="real import into OpenCTI for this run. The mode is normally set by DRY_RUN in "
                             "config.py (True as delivered): this option overrides it")
parser.set_defaults(dry_run=None)   # neither option: DRY_RUN of config.py
parser.add_argument("--start-line", type=int, default=0, metavar="N",
                    help="resume a run that stopped before the end: N = last 'Line N' displayed. Default 0")
parser.add_argument("--no-check-size", action="store_true", help="do not check the size of the files")
parser.add_argument("--no-check-hash", action="store_true", help="do not check the hash of the files")
args = parser.parse_args()

# Settings shared by all the scripts: config.py, in the scripts folder
# No __pycache__ folder: config.py is not compiled to disk (the compiled copy would hold its secrets)
sys.dont_write_bytecode = True
try:
    import config  # noqa: E402
except ImportError:
    stop("config.py not found: put it in the scripts folder, then fill it in (see the README)")

import stix2  # noqa: E402
from dateutil.parser import parse  # noqa: E402
from pycti import Identity, OpenCTIApiClient, OpenCTIConnector, Report  # noqa: E402

DRY_RUN = config.DRY_RUN if args.dry_run is None else args.dry_run
START_LINE = args.start_line
CHECK_SIZE = config.CHECK_SIZE and not args.no_check_size   # size of the file = "file_size" column
CHECK_HASH = config.CHECK_HASH and not args.no_check_hash   # hash of the file = "hash" column (MD5, SHA-1 or SHA-256)

# OpenCTI connection (config.py)
# author_name: author (created_by) of the reports created for the files, and connector name "<author_name> ThreatQ Import"
author_name = config.AUTHOR_NAME
url = config.OPENCTI_URL
token = config.OPENCTI_TOKEN
connector_id = config.CONNECTOR_ID
SSL_VERIFY = getattr(config, "OPENCTI_SSL_VERIFY", True)   # False: certificate of OpenCTI not checked

# Files and folders (config.py, run from the project folder)
FILE_PREFIX = config.FILE_PREFIX
JSON_DIR = config.JSON_DIR
OUTPUT_DIR = config.OUTPUT_DIR
LOG_TO_FILE = config.LOG_TO_FILE
FILES_JSONL = os.path.join(JSON_DIR, FILE_PREFIX + "_files.jsonl")
# Full path of the copy of the ThreatQ attachment storage, prefixed to the "path" column of each file
FILES_DIR = config.FILES_DIR

REPORT_NAME_FIELD = "title" # report name: "title" or "name" (file name), the other one if empty
NO_TRIGGER_IMPORT = True    # True: the file is only stored on the report
                            # False: OpenCTI also sends it to the active import connectors (content extraction)
TLP_OVERRIDE = {}           # {tq_id: "AMBER"}: manual TLP of a file, wins over the others

# MIME type by ThreatQ content_type_id (table content_types), DEFAULT_MIME if unknown
CONTENT_TYPES = {1: "application/pdf"}
DEFAULT_MIME = "application/octet-stream"

HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}

WAIT_REPORT = 300          # max seconds waiting for the report before attaching the file
MAX_RETRIES = 8            # attempts per upload on error (504, network drop...)
RETRY_WAIT = 30            # wait in seconds: 30, 60, 90... (capped at 300)
MAX_REFS = 20              # maximum number of "Reference" external references (URL) per report
SOURCE_LABEL = "Source: {}"  # label of each ThreatQ source of a file (except a source named AUTHOR_NAME)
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
    log("[INFO] Log file: " + LOG_FILE)

stats = Counter()   # counters displayed in the final summary
sent_by_type = Counter()   # objects sent, by type

AUTHOR = stix2.Identity(
    id=Identity.generate_id(author_name, "organization"),
    name=author_name,
    identity_class="organization",
)

def to_utc(value):
    """ThreatQ date -> UTC datetime without time zone. ISO dates (written by the extraction) are read by
    fromisoformat, fast. Other formats: dateutil, slower."""
    s = str(value)
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        d = parse(s)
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
    """Report of a file: author, dates, TLP, labels (tags, attributes, sources), URL external references, description,
    type of the file."""
    n = report_name(row)
    if not n:
        raise ValueError("no title and no name")
    created = to_utc(row["created_at"])
    modified = max(created, to_utc(row.get("updated_at") or row["created_at"]))

    labels = [str(t) for t in (row.get("tags") or []) if t]
    # ThreatQ sources: labels "Source: <name>" (SOURCE_LABEL), except a source named AUTHOR_NAME (already the author).
    # No external reference per source: a reference shared by many objects slows down the ingestion
    source_labels = 0
    for s in row.get("sources") or []:
        src = str(s.get("name") or "").strip()
        if not src or src == author_name:
            continue
        label = SOURCE_LABEL.format(src)
        if label not in labels:
            labels.append(label)
            source_labels += 1
    if source_labels:
        stats["files with \"Source:\" labels"] += 1

    # External references: "Reference" attribute only (URL specific to the file)
    external_references = []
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
    stop(f"{FILES_JSONL} not found: run TQtoJSON_Objects.py")
if not os.path.isdir(FILES_DIR):
    stop(f"FILES_DIR not found: {FILES_DIR} (folder holding the copy of the ThreatQ file storage, "
         "set FILES_DIR in config.py)")
log("[INFO] Mode " + ("DRY_RUN (nothing sent)" if DRY_RUN else "IMPORT") + f", files read from {FILES_DIR}"
    + ("" if CHECK_SIZE else ", size NOT checked") + ("" if CHECK_HASH else ", hash NOT checked"))

# 1. Connection to OpenCTI and connector registration (not in DRY_RUN)
def connect():
    """OpenCTI client. OPENCTI_SSL_VERIFY = False: one warning here instead of one per request."""
    if not SSL_VERIFY:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log("[WARNING] OPENCTI_SSL_VERIFY = False in config.py: the certificate of OpenCTI is not checked")
    return OpenCTIApiClient(url=url, token=token, ssl_verify=SSL_VERIFY)


client = None
if not DRY_RUN:
    client = connect()
    if not hasattr(client, "send_bundle_to_api") or not hasattr(client.stix_domain_object, "add_file"):
        stop("This pycti version lacks send_bundle_to_api or add_file: install the exact instance version.")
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
                    "Resume with --start-line N, N = last 'Line N' displayed."
                ) from e
            wait = min(RETRY_WAIT * attempt, 300)
            msg = " ".join(str(e).split())[:120]
            log(f"[WARNING] {action} failed (attempt {attempt}/{MAX_RETRIES}): {msg} -> retrying in {wait} s")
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
                               "(check the worker logs and the connector queue, then resume with --start-line)")
        time.sleep(5)

# 2. Main loop: 1 line = 1 file = 1 report
with open(FILES_JSONL, "rb") as fb:
    total_lines = sum(1 for _ in fb)
log(f"[INFO] {total_lines} lines in {FILES_JSONL}, starting at line {START_LINE}")

done = missing = rejected = errors = 0
started = time.time()
with open(FILES_JSONL, "r", encoding="utf-8") as f:
    for line_no, line in enumerate(f):
        if line_no < START_LINE:
            continue
        line = line.strip()
        if not line:
            continue
        log(f"[INFO] Line {line_no} / {total_lines}"
            + progress(line_no - START_LINE, total_lines - line_no, started, "files"))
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
            with_retry("Report upload", partial(client.send_bundle_to_api, connector_id=connector_id, bundle=bundle))
            sent_by_type["report"] += 1
            sent_by_type[f"identity (author {author_name})"] += 1
            internal_id = wait_for_report(report.id)
            with_retry("File upload", partial(
                client.stix_domain_object.add_file,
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
    log(f"[INFO] {k}: {stats[k]}")
