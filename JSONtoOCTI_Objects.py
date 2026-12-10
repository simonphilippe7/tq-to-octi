#!/usr/bin/env python3
# Ingests the ThreatQ objects other than indicators into OpenCTI, from JSON/<FILE_PREFIX>_<type>.jsonl
# (TQtoJSON_Objects.py). Types, in the ORDER sequence:
#   organizations   -> Organization (Identity)
#   intrusion_sets  -> Intrusion Set (same ADVERSARY_RENAME as JSONtoOCTI_Indicators.py)
#   attack_patterns -> Attack Pattern matched to MITRE by its Txxxx ID (minimal object, no author nor TLP)
#   malwares        -> Malware (raw ThreatQ name), -uses-> attack pattern
#   yara            -> YARA indicator
#   incidents       -> Incident, -targets-> organization, -attributed-to-> intrusion set
#   vulnerabilities -> Vulnerability (CVE) enriched with the exported content only: labels, external references, TLP
#                      (never description nor CVSS), merged with the CVE already present in OpenCTI if any
#   reports         -> Report, with its linked objects: indicators, attack patterns, intrusion sets, malwares, CVEs
# Attachments (<FILE_PREFIX>_files.jsonl) are handled by JSONtoOCTI_Files.py. A missing file is skipped with a warning.
# Each ThreatQ link is read on one side only (reports, incidents, malwares). Deterministic IDs, same as
# JSONtoOCTI_Indicators.py: a rerun creates no duplicate.
# Mode: DRY_RUN in config.py (True as delivered = dry run: objects built, nothing sent, the attack pattern check still
# reads OpenCTI). --import / --dry-run override it for one run.
# --with-expired (step 8): the indicator files are read only to find the IDs of the indicators linked to the reports.
# No indicator is sent by this script, only the reports with their full list of linked objects.
# Attack pattern check (--no-ap-check to skip it): before sending, each attack pattern is looked up in OpenCTI by its
# MITRE ID. Results in the log and in OUTPUTS/<FILE_PREFIX>_attack_patterns_octi_check_<YYYYMMDD_HHMMSS>.csv.
# Run it before the first import.
# Resume a run that stopped before the end: --only <current type> <following types> --start-line N,
# N = second-to-last "Line N" displayed.
# Settings (OpenCTI, prefix, folders): config.py. Run options: on the command line (--help).
# Output lines: HH:MM:SS  [INFO|WARNING|ERROR|STOP]  message.
#
# Run: python3 JSONtoOCTI_Objects.py [--dry-run | --import] [--only TYPE ...] [--start-line N] [--test-limit N]
#      [--with-expired] [--batch-size N] [--no-ap-check] (output also written to OUTPUTS/)
# Requirements: pip install "pycti==<exact instance version>" stix2 python-dateutil

import argparse
import csv
import json
import logging
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from random import shuffle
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


# Run options (python3 JSONtoOCTI_Objects.py --help), read first: --help needs neither config.py nor pycti
parser = argparse.ArgumentParser(description="Ingests the ThreatQ objects other than indicators into OpenCTI.")
mode_group = parser.add_mutually_exclusive_group()
mode_group.add_argument("--dry-run", dest="dry_run", action="store_true",
                        help="dry run for this run: build the objects and display the summary, send nothing "
                             "(the attack pattern check still reads OpenCTI). The mode is normally set by DRY_RUN "
                             "in config.py (True as delivered): this option overrides it")
mode_group.add_argument("--import", dest="dry_run", action="store_false",
                        help="real import into OpenCTI for this run. The mode is normally set by DRY_RUN in "
                             "config.py (True as delivered): this option overrides it")
parser.set_defaults(dry_run=None)   # neither option: DRY_RUN of config.py
parser.add_argument("--only", nargs="+", default=[], metavar="TYPE",
                    help="process these types only (resume, rerun of one type): organizations intrusion_sets "
                         "attack_patterns malwares yara incidents vulnerabilities reports. Default: all")
parser.add_argument("--start-line", type=int, default=0, metavar="N",
                    help="resume a run that stopped before the end: N = second-to-last 'Line N' displayed, "
                         "applies to the first type "
                         "processed. Default 0")
parser.add_argument("--test-limit", type=int, default=0, metavar="N",
                    help="first N lines of each type only (test). Default 0 = everything")
parser.add_argument("--with-expired", action="store_true",
                    help="link the reports to the expired indicators too: reads both indicator files "
                         "(<FILE_PREFIX>_indicators.jsonl and _indicators_expired.jsonl) to find their IDs, sends "
                         "only the reports, never an indicator (step 8: --import --only reports --with-expired)")
parser.add_argument("--batch-size", type=int, default=None, metavar="N",
                    help="distinct STIX objects per bundle (author and report linked objects counted in). "
                         "Default: BATCH_SIZE of config.py")
parser.add_argument("--no-ap-check", action="store_true",
                    help="skip the attack pattern check (read-only lookup in OpenCTI)")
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
from pycti import (  # noqa: E402
    AttackPattern,
    Identity,
    Incident,
    Indicator,
    IntrusionSet,
    Malware,
    OpenCTIApiClient,
    OpenCTIConnector,
    Report,
    StixCoreRelationship,
    Vulnerability,
)

try:  # same test as JSONtoOCTI_Indicators.py: without this observable, User-agents are not imported there
    from pycti import CustomObservableUserAgent  # noqa: E402
except ImportError:
    CustomObservableUserAgent = None

DRY_RUN = config.DRY_RUN if args.dry_run is None else args.dry_run
ONLY = args.only                  # [] = all ORDER types, otherwise only these (resume, rerun of one type)
START_LINE = args.start_line      # applies to the first type processed
TEST_LIMIT = args.test_limit      # 0 = everything, x = first x lines of each type (test)
BATCH_SIZE = args.batch_size or config.BATCH_SIZE   # distinct STIX objects per bundle (author, linked objects in)
AP_CHECK = not args.no_ap_check   # attack pattern check (read-only, also in dry run: OpenCTI URL and token needed)

# OpenCTI connection (config.py)
# author_name: author (created_by) of all the objects (except attack patterns, sent without author), only object of a
# report without linked object (EMPTY_REPORT_REF), and connector name "<author_name> ThreatQ Import"
author_name = config.AUTHOR_NAME
url = config.OPENCTI_URL
token = config.OPENCTI_TOKEN
connector_id = config.CONNECTOR_ID
SSL_VERIFY = getattr(config, "OPENCTI_SSL_VERIFY", True)   # False: certificate of OpenCTI not checked

# Files and folders (config.py, run from the project folder)
FILE_PREFIX = config.FILE_PREFIX
JSON_DIR = config.JSON_DIR
OUTPUT_DIR = config.OUTPUT_DIR    # log and CSV report of each run, created if missing
LOG_TO_FILE = config.LOG_TO_FILE
# Indicator files read to link the reports to their indicators (--with-expired: the expired ones too, step 8)
INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl"]
if args.with_expired:
    INDICATOR_FILES.append(FILE_PREFIX + "_indicators_expired.jsonl")

# Attack pattern check settings
MITRE_AUTHOR = "The MITRE Corporation"   # author of the MITRE connector objects, "" = author not checked
AP_LOG_TOP = 10              # attack patterns logged per status not linked, 0 = table only
PYCTI_LOG_LEVEL = "warning"  # "info" to display the pycti log lines

# Types processed, in import order (<FILE_PREFIX>_<type>.jsonl file)
ORDER = ["organizations", "intrusion_sets", "attack_patterns", "malwares", "yara", "incidents", "vulnerabilities",
         "reports"]

MAX_REFS = 20                # maximum number of "Reference" external references (URL) per object
SOURCE_LABEL = "Source: {}"  # label of each ThreatQ source of an object (except a source named AUTHOR_NAME)
DEFAULT_CONFIDENCE = 50
EMPTY_REPORT_REF = True      # report without linked object: the author is its only object. False: not imported
MAX_RETRIES = 8              # attempts per bundle on error (504, network drop...)
RETRY_WAIT = 30              # wait in seconds: 30, 60, 90... (capped at 300)
PROGRESS_EVERY = 1000        # one progress line every N lines, with the rate and the estimated time left
DATE_FMT = "%Y-%m-%dT%H:%M:%SZ"

# Indicator patterns, identical to TYPES / HASHES of JSONtoOCTI_Indicators.py (same STIX ID)
INDICATOR_PATTERNS = {
    "IP Address": "ipv4-addr:value",
    "IPv6 Address": "ipv6-addr:value",
    "FQDN": "domain-name:value",
    "URL": "url:value",
    "Email Address": "email-addr:value",
    "Filename": "file:name",
    "Email Attachment": "file:name",
    "Email Subject": "email-message:subject",
    "Registry Key": "windows-registry-key:key",
    "Mutex": "mutex:name",
    "User-agent": "user-agent:value",
}
if CustomObservableUserAgent is None:
    del INDICATOR_PATTERNS["User-agent"]
HASHES = {"MD5": "MD5", "SHA-1": "SHA-1", "SHA-256": "SHA-256", "SHA-512": "SHA-512", "Fuzzy Hash": "SSDEEP"}

# ThreatQ attributes -> labels "prefix:value" (None = no prefix), same list as JSONtoOCTI_Files.py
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
# Also read: "Reference" (URL external references), "TLP" and "Incident Type". Other attributes are ignored.

# Adversaries spelled in several ways: config.py (shared with JSONtoOCTI_Indicators.py)
ADVERSARY_RENAME = config.ADVERSARY_RENAME

# ThreatQ TLP -> STIX marking, DEFAULT_TLP if missing
# Priority: the TLP attribute of the object, then the TLP of the sources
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
# Rank of the TLP (most restrictive kept) and display name
TLP_RANK = {"WHITE": 1, "CLEAR": 1, "GREEN": 2, "AMBER": 3, "AMBER+STRICT": 4, "RED": 5}
TLP_NAMES = {stix2.TLP_WHITE.id: "CLEAR", stix2.TLP_GREEN.id: "GREEN", stix2.TLP_AMBER.id: "AMBER",
             TLP_AMBER_STRICT.id: "AMBER+STRICT", stix2.TLP_RED.id: "RED"}

# ThreatQ attack pattern name "T1195 - Supply Chain Compromise" or "T1059.001 - PowerShell"
MITRE_NAME = re.compile(r"^(T\d{4}(?:\.\d{3})?)\s+-\s+(.+)$", re.I)
# Start of line of the indicator files: fast read of tq_id without parsing the whole line
TQ_ID_START = re.compile(r'^\{"tq_id": (\d+)')


# Copy of the terminal output (stdout and stderr) in <OUTPUT_DIR>/<script name>_<YYYYMMDD_HHMMSS>.log

RUN_STAMP = time.strftime("%Y%m%d_%H%M%S")  # timestamp of the run, shared by the log file and the CSV report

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
    path = os.path.join(OUTPUT_DIR, name + "_" + RUN_STAMP + ".log")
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
sent_by_type = Counter()   # objects sent, by type (an object present in several bundles is counted in each)

AUTHOR = stix2.Identity(
    id=Identity.generate_id(author_name, "organization"),
    name=author_name,
    identity_class="organization",
)


def to_utc(value):
    """ThreatQ date -> UTC datetime without timezone. ISO dates (written by the extraction) are read by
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


def esc(value):
    """Escapes the backslash and the apostrophe to get a valid STIX pattern."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def rel(rel_type, source_id, target_id):
    return stix2.Relationship(
        id=StixCoreRelationship.generate_id(rel_type, source_id, target_id),
        relationship_type=rel_type,
        source_ref=source_id,
        target_ref=target_id,
    )


def path_of(code):
    return os.path.join(JSON_DIR, f"{FILE_PREFIX}_{code}.jsonl")


def read_rows(path, start=0, limit=0):
    """Non-empty lines of a JSON Lines file: (line number, text). Lines before start are skipped."""
    n = 0
    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f):
            if line_no < start:
                continue
            line = line.strip()
            if not line:
                continue
            if limit and n >= limit:
                break
            n += 1
            yield line_no, line


def name_of(row):
    return str(row.get("tq_name") or "").strip()


def attr(row, name):
    """First non-empty value of an attribute, otherwise None."""
    for a in row.get("attributes") or []:
        if a.get("name") == name and a.get("value") is not None and str(a["value"]).strip():
            return str(a["value"]).strip()
    return None


def adversary_name(row):
    n = name_of(row)
    return ADVERSARY_RENAME.get(n, n)


def mitre(row):
    """(MITRE ID, name) from the ThreatQ name, or (None, raw name) if the format is not recognized."""
    m = MITRE_NAME.match(name_of(row))
    if m:
        return m.group(1).upper(), m.group(2).strip()
    return None, name_of(row)


# STIX ID per type (same computation when preparing links and when building objects)

def org_id(row):
    return Identity.generate_id(name_of(row), "organization")


def intrusion_set_id(row):
    return IntrusionSet.generate_id(adversary_name(row))


def malware_id(row):
    return Malware.generate_id(name_of(row))


def attack_pattern_id(row):
    mid, n = mitre(row)
    return AttackPattern.generate_id(n, mid)


def indicator_pattern(row):
    """STIX pattern of an indicator line, as in JSONtoOCTI_Indicators.py. None if unsupported type."""
    value = str(row.get("value") or "").strip()
    ioc_type = row.get("type")
    if ioc_type in INDICATOR_PATTERNS:
        return f"[{INDICATOR_PATTERNS[ioc_type]} = '{esc(value)}']"
    if ioc_type in HASHES:
        return f"[file:hashes.'{HASHES[ioc_type]}' = '{esc(value)}']"
    return None


def common(row):
    """Common properties: author, dates, TLP, labels (tags, attributes, sources), URL external references, confidence,
    description."""
    src_marking = TLP.get(str(row.get("tlp") or "").strip().upper(), DEFAULT_TLP)
    marking = TLP.get(str(row.get("tlp_attribute") or "").strip().upper(), src_marking)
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
        stats[f"{row.get('tq_type') or 'objects'} with \"Source:\" labels"] += 1

    # External references: "Reference" attribute only (URL specific to the object)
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

    props = dict(
        created_by_ref=AUTHOR.id,
        created=fmt(created),
        modified=fmt(modified),
        object_marking_refs=[marking.id],
        confidence=DEFAULT_CONFIDENCE,
    )
    if labels:
        props["labels"] = labels
    if external_references:
        props["external_references"] = external_references
    if descs:
        props["description"] = "\n\n".join(descs)
    return props


def targets(row, code, ids, missing=None):
    """STIX IDs of the linked objects of a given type. A link to an object missing from the files is counted, not created."""
    out = []
    for link in row.get("links") or []:
        if link.get("type") != code:
            continue
        target = ids.get(link.get("id"))
        if target:
            out.append(target)
        else:
            stats[missing or f"links {row.get('tq_type')} -> {code} to an object missing from the files"] += 1
    return out


# Building STIX objects: (entities, relationships), ([], []) if the line is ignored

def build_organization(row):
    n = name_of(row)
    if not n:
        stats["organizations without name (ignored)"] += 1
        return [], []
    props = common(row)
    contact = str(row.get("contact_information") or "").strip()
    if contact:
        props["contact_information"] = contact
    return [stix2.Identity(id=org_id(row), name=n, identity_class="organization", **props)], []


def build_intrusion_set(row):
    n = adversary_name(row)
    if not n:
        stats["intrusion sets without name (ignored)"] += 1
        return [], []
    return [stix2.IntrusionSet(id=intrusion_set_id(row), name=n, **common(row))], []


def build_attack_pattern(row):
    # Minimal object (name + MITRE ID): merges with the MITRE attack pattern already present, without modifying it
    mid, n = mitre(row)
    if not n:
        stats["attack patterns without name (ignored)"] += 1
        return [], []
    kwargs = dict(id=attack_pattern_id(row), name=n)
    if mid:
        kwargs["custom_properties"] = {"x_mitre_id": mid}
    else:
        stats["attack patterns without MITRE ID (name kept as is)"] += 1
    return [stix2.AttackPattern(**kwargs)], []


def build_malware(row):
    n = name_of(row)
    if not n:
        stats["malwares without name (ignored)"] += 1
        return [], []
    mid = malware_id(row)
    rels = [rel("uses", mid, t) for t in targets(row, "attack_pattern", IDS["attack_pattern"])]
    return [stix2.Malware(id=mid, name=n, is_family=True, **common(row))], rels


def build_yara(row):
    rule = str(row.get("value") or "").strip()
    if not rule:
        stats["empty yara rules (ignored)"] += 1
        return [], []
    n = str(row.get("name") or "").strip() or rule.split("\n")[0][:100]
    indicator = stix2.Indicator(
        id=Indicator.generate_id(rule),
        name=n,
        pattern_type="yara",
        pattern=rule,
        custom_properties={
            "x_opencti_main_observable_type": "StixFile",
            "x_opencti_detection": row.get("status_name") == "Active",
        },
        **common(row),
    )
    return [indicator], []


def build_incident(row):
    n = name_of(row)
    if not n:
        stats["incidents without name (ignored)"] += 1
        return [], []
    props = common(row)
    custom = {}
    incident_type = attr(row, "Incident Type")
    if incident_type:
        custom["incident_type"] = incident_type
    first_seen = to_utc(row["started_at"]) if row.get("started_at") else None
    last_seen = to_utc(row["ended_at"]) if row.get("ended_at") else None
    if first_seen:
        custom["first_seen"] = fmt(first_seen)
    if last_seen and (first_seen is None or last_seen >= first_seen):
        custom["last_seen"] = fmt(last_seen)
    iid = Incident.generate_id(n, props["created"])
    rels = [rel("targets", iid, t) for t in targets(row, "identity", IDS["identity"])]
    rels += [rel("attributed-to", iid, t) for t in targets(row, "adversary", IDS["adversary"])]
    kwargs = dict(id=iid, name=n, **props)
    if custom:
        kwargs["custom_properties"] = custom
    return [stix2.Incident(**kwargs)], rels


def build_vulnerability(row):
    # Labels, external references and TLP only: no description nor CVSS, the CVE keeps its other data
    n = name_of(row)
    if not n:
        stats["vulnerabilities without name (ignored)"] += 1
        return [], []
    props = common(row)
    props.pop("description", None)
    # TLP: the most restrictive of the sources and of the TLP attribute
    names = [str(row.get(k) or "").strip().upper() for k in ("tlp", "tlp_attribute")]
    names = [x for x in names if x in TLP]
    marking = TLP[max(names, key=lambda x: TLP_RANK[x])] if names else DEFAULT_TLP
    props["object_marking_refs"] = [marking.id]
    stats[f"vulnerabilities with TLP {TLP_NAMES.get(marking.id, marking.id)}"] += 1
    return [stix2.Vulnerability(id=Vulnerability.generate_id(n), name=n, **props)], []


def build_report(row):
    n = name_of(row)
    if not n:
        stats["reports without title (ignored)"] += 1
        return [], []
    props = common(row)
    published = fmt(to_utc(row.get("happened_at") or row["created_at"]))
    ents = []
    refs = targets(row, "indicator", IDS["indicator"],
                   "links report -> indicator missing from INDICATOR_FILES (Expired, unsupported type or empty list)")
    refs += targets(row, "attack_pattern", IDS["attack_pattern"])
    refs += targets(row, "adversary", IDS["adversary"])
    refs += targets(row, "malware", IDS["malware"])
    # CVE: minimal object (name only), merged with the vulnerability already present in OpenCTI if any
    for link in row.get("links") or []:
        if link.get("type") != "vulnerability":
            continue
        cve = str(link.get("name") or "").strip()
        if not cve:
            stats["links report -> vulnerability without name (ignored)"] += 1
            continue
        vuln = stix2.Vulnerability(id=Vulnerability.generate_id(cve), name=cve)
        ents.append(vuln)
        refs.append(vuln.id)
    refs = list(dict.fromkeys(refs))
    if not refs:
        if not EMPTY_REPORT_REF:
            stats["reports without linked object (not imported, EMPTY_REPORT_REF = False)"] += 1
            return [], []
        stats["reports without linked object (author as only object)"] += 1
        refs = [AUTHOR.id]
    stats["report: total linked objects"] += len(refs)
    stats["report: largest number of linked objects"] = max(stats["report: largest number of linked objects"], len(refs))
    report = stix2.Report(
        id=Report.generate_id(n, published),
        name=n,
        published=published,
        report_types=[row.get("type_name") or "threat-report"],
        object_refs=refs,
        **props,
    )
    return [report] + ents, []


BUILDERS = {
    "organizations": build_organization,
    "intrusion_sets": build_intrusion_set,
    "attack_patterns": build_attack_pattern,
    "malwares": build_malware,
    "yara": build_yara,
    "incidents": build_incident,
    "vulnerabilities": build_vulnerability,
    "reports": build_report,
}


# Attack pattern check (read-only): are the ThreatQ attack patterns linked to existing OpenCTI attack patterns?

AP_CHECK_FIELDS = ["status", "tq_id", "tq_name", "mitre_id", "stix_id", "octi_name", "octi_author", "octi_same_name",
                   "events_linked"]
AP_CHECK_ORDER = ["NOT_FOUND", "REVOKED", "OTHER_AUTHOR", "NO_MITRE_ID", "RENAMED", "OK"]
AP_NOT_LINKED = {
    "NOT_FOUND": "not in OpenCTI, the import creates a new attack pattern",
    "REVOKED": "revoked in OpenCTI, the reports will point to it",
    "OTHER_AUTHOR": "in OpenCTI, but not created by MITRE_AUTHOR (previous import or other source)",
    "NO_MITRE_ID": "no MITRE ID in the ThreatQ name, the import creates an attack pattern with the ThreatQ name",
}


def same_name(tq_name, octi_name):
    """ThreatQ name equal to the OpenCTI name, case ignored ("Parent: Sub-technique" accepted for a sub-technique)."""
    a, b = tq_name.strip().lower(), str(octi_name or "").strip().lower()
    return bool(b) and (a == b or a.endswith(": " + b))


def check_attack_patterns():
    """Looks up each ThreatQ attack pattern in OpenCTI by its STIX ID (from its MITRE ID). Logs, then writes the CSV."""
    octi = client.attack_pattern.list(
        getAll=True,
        customAttributes="id standard_id name x_mitre_id revoked createdBy { ... on Identity { id name } }",
    )
    by_id = {a["standard_id"]: a for a in octi}
    by_name = {}
    for a in octi:
        if not a.get("revoked"):
            by_name.setdefault(str(a.get("name") or "").strip().lower(), []).append(a)
    log(f"[INFO] === attack pattern check (read-only): {len(octi)} attack patterns in OpenCTI, "
        f"{sum(1 for a in octi if a.get('revoked'))} revoked")

    # Events linked to each ThreatQ attack pattern (reports file), to rank the cases
    events = Counter()
    if os.path.exists(path_of("reports")):
        for _, line in read_rows(path_of("reports")):
            for link in json.loads(line).get("links") or []:
                if link.get("type") == "attack_pattern":
                    events[link.get("id")] += 1
    else:
        log(f"[WARNING] {path_of('reports')} not found: events_linked left at 0")

    rows = []
    authors = Counter()
    for _, line in read_rows(path_of("attack_patterns")):
        row = json.loads(line)
        mid, n = mitre(row)
        if not n:
            continue
        sid = attack_pattern_id(row)
        found = by_id.get(sid)
        author = str(((found or {}).get("createdBy") or {}).get("name") or "")
        if found:
            authors[author or "(none)"] += 1
        if not mid:
            status = "NO_MITRE_ID"
        elif not found:
            status = "NOT_FOUND"
        elif found.get("revoked"):
            status = "REVOKED"
        elif MITRE_AUTHOR and author != MITRE_AUTHOR:
            status = "OTHER_AUTHOR"
        elif not same_name(n, found.get("name")):
            status = "RENAMED"
        else:
            status = "OK"
        # Active OpenCTI attack patterns with the same name and a MITRE ID (often the replacement of a revoked one)
        keys = {n.strip().lower(), n.split(": ")[-1].strip().lower()}
        same = {a["standard_id"]: a for k in keys for a in by_name.get(k, [])
                if a["standard_id"] != sid and a.get("x_mitre_id")}
        rows.append({
            "status": status,
            "tq_id": row.get("tq_id"),
            "tq_name": name_of(row),
            "mitre_id": mid or "",
            "stix_id": sid,
            "octi_name": (found or {}).get("name") or "",
            "octi_author": author,
            "octi_same_name": ", ".join(a["x_mitre_id"] for a in same.values()),
            "events_linked": events.get(row.get("tq_id"), 0),
        })

    rows.sort(key=lambda r: (AP_CHECK_ORDER.index(r["status"]), -r["events_linked"]))
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    out = os.path.join(OUTPUT_DIR, f"{FILE_PREFIX}_attack_patterns_octi_check_{RUN_STAMP}.csv")
    with open(out, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=AP_CHECK_FIELDS, delimiter=";")
        w.writeheader()
        w.writerows(rows)

    log("[INFO] Attack pattern check (status, attack patterns, links to events):")
    for s in AP_CHECK_ORDER:
        sel = [r for r in rows if r["status"] == s]
        log(f"[INFO]   {s:<13} {len(sel):>6} {sum(r['events_linked'] for r in sel):>9}")
    log("[INFO] Authors of the attack patterns found in OpenCTI: "
        + (", ".join(f"{k} {v}" for k, v in authors.most_common()) or "none"))

    # Statuses not linked: one line each, then its AP_LOG_TOP attack patterns most linked to events (rows are sorted)
    for s in AP_CHECK_ORDER:
        sel = [r for r in rows if r["status"] == s]
        if s not in AP_NOT_LINKED or not sel:
            continue
        top = sel[:AP_LOG_TOP] if AP_LOG_TOP > 0 else []
        log(f"[WARNING] {s}: {len(sel)} attack patterns, {sum(r['events_linked'] for r in sel)} events, "
            f"{AP_NOT_LINKED[s]}" + (". Most linked:" if top else ""))
        for r in top:
            line = f"[WARNING]   {r['tq_name']} (ThreatQ id {r['tq_id']}, {r['events_linked']} events)"
            if s == "OTHER_AUTHOR":
                line += f", author {r['octi_author'] or 'none'}"
            if r["octi_same_name"]:
                line += f", same name: {r['octi_same_name']}"
            log(line)
        if top and len(sel) > len(top):
            log(f"[WARNING]   ... {len(sel) - len(top)} more in the CSV")
    log(f"[INFO] All attack patterns: {out}")

    counts = Counter(r["status"] for r in rows)
    not_linked = ", ".join(f"{s} {counts[s]}" for s in AP_CHECK_ORDER if s in AP_NOT_LINKED and counts[s])
    return "attack pattern check: " + (not_linked or "all linked") + f" (details: {out})"


# 0. Configuration checks

unknown = [c for c in ONLY if c not in ORDER]
if unknown:
    stop("--only: unknown types: " + ", ".join(unknown) + " (possible values: " + ", ".join(ORDER) + ")")
todo = [c for c in ORDER if not ONLY or c in ONLY]
absent = [c for c in todo if not os.path.exists(path_of(c))]
for c in absent:
    if ONLY:
        stop(f"{path_of(c)} not found: run TQtoJSON_Objects.py")
    log(f"[WARNING] {path_of(c)} not found: {c} skipped (type without object, or not exported by TQtoJSON_Objects.py)")
todo = [c for c in todo if c not in absent]
log("[INFO] Mode " + ("DRY_RUN (nothing sent)" if DRY_RUN else "IMPORT") + ": " + ", ".join(todo))

# 1. STIX IDs of the link target objects (ThreatQ tq_id -> STIX ID), read from all files
IDS = {}
for code, file_code, fn in (
    ("identity", "organizations", org_id),
    ("adversary", "intrusion_sets", intrusion_set_id),
    ("attack_pattern", "attack_patterns", attack_pattern_id),
    ("malware", "malwares", malware_id),
):
    IDS[code] = {}
    p = path_of(file_code)
    if not os.path.exists(p):
        log(f"[WARNING] {p} not found: links to {code} will be counted as missing")
        continue
    for _, line in read_rows(p):
        row = json.loads(line)
        if name_of(row):
            IDS[code][row["tq_id"]] = fn(row)
    log(f"[INFO] {len(IDS[code])} {code} IDs prepared from {p}")

# 2. STIX IDs of the indicators linked to the reports, recomputed from the indicator files
IDS["indicator"] = {}
if "reports" in todo and INDICATOR_FILES:
    start = START_LINE if todo[0] == "reports" else 0
    needed = set()
    for _, line in read_rows(path_of("reports"), start, TEST_LIMIT):
        for link in json.loads(line).get("links") or []:
            if link.get("type") == "indicator":
                needed.add(link.get("id"))
    for fname in INDICATOR_FILES:
        p = os.path.join(JSON_DIR, fname)
        if not os.path.exists(p):
            stop(f"{p} not found: run TQtoJSON_Indicators.py"
                 + (" --expired, or run without --with-expired" if "_expired" in fname else ""))
        for _, line in read_rows(p):
            m = TQ_ID_START.match(line)
            if m and int(m.group(1)) not in needed:
                continue
            row = json.loads(line)
            if row.get("tq_id") not in needed:
                continue
            pattern = indicator_pattern(row)
            if pattern:
                IDS["indicator"][row["tq_id"]] = Indicator.generate_id(pattern)
    log(f"[INFO] {len(needed)} indicators linked to the reports, {len(IDS['indicator'])} found in "
        + ", ".join(INDICATOR_FILES))

# 3. Connection to OpenCTI: import (not in DRY_RUN), or read-only for the attack pattern check (DRY_RUN included)

def connect():
    """OpenCTI client. OPENCTI_SSL_VERIFY = False: one warning here instead of one per request."""
    if not SSL_VERIFY:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log("[WARNING] OPENCTI_SSL_VERIFY = False in config.py: the certificate of OpenCTI is not checked")
    return OpenCTIApiClient(url=url, token=token, ssl_verify=SSL_VERIFY, log_level=PYCTI_LOG_LEVEL)


ap_check = AP_CHECK and "attack_patterns" in todo
client = None
if DRY_RUN and ap_check:
    try:
        client = connect()
    except Exception as e:
        stop(f"OpenCTI connection failed, needed by the attack pattern check: {e}. "
             "Fill OPENCTI_URL and OPENCTI_TOKEN in config.py, or run with --no-ap-check")
if not DRY_RUN:
    client = connect()
    if not hasattr(client, "send_bundle_to_api"):
        stop("This pycti version has no send_bundle_to_api: install the exact instance version.")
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

# 3b. Attack pattern check, before anything is sent
ap_summary = check_attack_patterns() if ap_check else ""

# Current batch: STIX ID -> object (an object repeated in the batch is sent once)
bundle_entities = {}
bundle_relationships = {}
bundles = 0   # number of bundles sent (built in DRY_RUN)


def send_with_retry(bundle):
    """Sends a bundle, retries on error (504, network drop...). A resend creates no duplicate."""
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            client.send_bundle_to_api(connector_id=connector_id, bundle=bundle)
            return
        except Exception as e:
            if attempt == MAX_RETRIES:
                raise RuntimeError(
                    f"Sending failed after {MAX_RETRIES} attempts. "
                    "Resume with --only <current type> <following types> --start-line N, "
                    "N = second-to-last 'Line N' displayed."
                ) from e
            wait = min(RETRY_WAIT * attempt, 300)
            msg = " ".join(str(e).split())[:120]
            log(f"[WARNING] Sending failed (attempt {attempt}/{MAX_RETRIES}): {msg} -> retrying in {wait} s")
            time.sleep(wait)


def kind(o):
    """Type shown in the recap: STIX type, with the author role, the identity class, the relationship or pattern type."""
    if o.id == AUTHOR.id:
        return f"identity (author {author_name})"
    if o.type == "identity":
        return f"identity ({o.get('identity_class', '')})"
    if o.type == "relationship":
        return f"relationship ({o.relationship_type})"
    if o.type == "indicator":
        return f"indicator ({o.pattern_type})"
    return o.type


def flush():
    """Sends the current batch (outside DRY_RUN), author first, then empties it. Returns its number of objects."""
    global bundles
    if not bundle_entities and not bundle_relationships:
        return 0
    rels = list(bundle_relationships.values())
    shuffle(rels)
    objects = [AUTHOR] + [o for o in bundle_entities.values() if o.id != AUTHOR.id] + rels
    bundle = stix2.Bundle(objects=objects, allow_custom=True).serialize()
    if not DRY_RUN:
        send_with_retry(bundle)
    for o in objects:
        sent_by_type[kind(o)] += 1
    bundles += 1
    bundle_entities.clear()
    bundle_relationships.clear()
    return len(objects)


# 4. Main loop: one type after another, each type fully sent before the next one

sent = 0
totals = {}
for i, code in enumerate(todo):
    p = path_of(code)
    start = START_LINE if i == 0 else 0
    with open(p, "rb") as fb:
        total_lines = sum(1 for _ in fb)
    log(f"[INFO] === {code}: {total_lines} lines in {p}, starting at line {start}"
        + (f", test limit {TEST_LIMIT}" if TEST_LIMIT else ""))
    built = skipped = errors = 0
    weight = 1   # the author, added to each bundle
    started = time.time()
    for line_no, line in read_rows(p, start, TEST_LIMIT):
        if line_no % PROGRESS_EVERY == 0:
            log(f"[INFO] {code}: Line {line_no} / {total_lines}"
                + progress(line_no - start, total_lines - line_no, started))
        try:
            row = json.loads(line)
            ents, rels = BUILDERS[code](row)
        except Exception as e:
            errors += 1
            log(f"[ERROR] {code} line {line_no} ignored: {e}")
            continue
        if not ents:
            skipped += 1
            continue
        built += 1
        # A line is added to the batch only once fully built
        # Distinct objects only: an object already in the batch (CVE linked by several reports...) counts once
        for o in ents:
            if o.id not in bundle_entities:
                bundle_entities[o.id] = o
                weight += 1 + (len(o.object_refs) if o.type == "report" else 0)
        for o in rels:
            if o.id not in bundle_relationships:
                bundle_relationships[o.id] = o
                weight += 1
        if weight >= BATCH_SIZE:
            sent += flush()
            weight = 1
    sent += flush()
    totals[code] = (built, skipped, errors)

# 5. Summary
log("[INFO] Summary" + (" (DRY_RUN: nothing was sent)" if DRY_RUN else ""))
for code, (built, skipped, errors) in totals.items():
    log(f"[INFO]   {code:<16} {built:>7} built, {skipped} ignored, {errors} in error")
for c in absent:
    log(f"[WARNING]   {c:<16} not imported: {path_of(c)} not found")
log(f"[INFO] {sent} STIX objects " + ("ready (not sent)" if DRY_RUN else "sent") + f" in {bundles} bundles. "
    "Objects by type (an object present in several bundles, such as the author, is counted in each):")
for k, v in sent_by_type.most_common():
    log(f"[INFO]   {v:>9}  {k}")
if ap_summary:
    log("[INFO] " + ap_summary)
for k in sorted(stats):
    log(f"[INFO] {k}: {stats[k]}")
