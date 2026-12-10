#!/usr/bin/env python3
# Ingests the ThreatQ indicators into OpenCTI, from JSON/<FILE_PREFIX>_indicators*.jsonl (TQtoJSON_Indicators.py).
# 1 line = 1 indicator: indicator + observable (based-on), indicates -> malware / intrusion set,
# IP located-at -> country. The Expired indicators (<FILE_PREFIX>_indicators_expired.jsonl) are imported as revoked.
# ThreatQ sources: the first one is the author (created_by), the other ones become labels "Source: <name>"
# (SOURCE_LABEL). No external reference per source: a reference shared by many objects slows down the ingestion.
# Mode: DRY_RUN in config.py (True as delivered = dry run: objects built, nothing sent).
# --import / --dry-run override it for one run.
# Deterministic IDs: a rerun creates no duplicate.
# Resume a run that stopped before the end: --start-line N, N = second-to-last "Line N" displayed
# (back to 0 at each file change).
# Settings (OpenCTI, prefix, folders): config.py. Run options: on the command line (--help).
# Output lines: HH:MM:SS  [INFO|WARNING|ERROR|STOP]  message. Repeated messages (unsupported type, attribute
# ignored): the first REPEAT_EXAMPLES of each kind are logged, the total is given in the summary.
#
# Run: python3 JSONtoOCTI_Indicators.py [--dry-run | --import] [--expired] [--start-line N] [--batch-size N]
#      (output also written to OUTPUTS/)
# Requirements: pip install "pycti==<exact instance version>" stix2 python-dateutil

import argparse
import json
import logging
import os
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


# Run options (python3 JSONtoOCTI_Indicators.py --help), read first: --help needs neither config.py nor pycti
parser = argparse.ArgumentParser(description="Ingests the ThreatQ indicators into OpenCTI.")
mode_group = parser.add_mutually_exclusive_group()
mode_group.add_argument("--dry-run", dest="dry_run", action="store_true",
                        help="dry run for this run: build the objects and display the summary, send nothing. "
                             "The mode is normally set by DRY_RUN in config.py (True as delivered): this option "
                             "overrides it")
mode_group.add_argument("--import", dest="dry_run", action="store_false",
                        help="real import into OpenCTI for this run. The mode is normally set by DRY_RUN in "
                             "config.py (True as delivered): this option overrides it")
parser.set_defaults(dry_run=None)   # neither option: DRY_RUN of config.py
parser.add_argument("--expired", action="store_true",
                    help="read <FILE_PREFIX>_indicators_expired.jsonl (Expired indicators, imported as revoked) "
                         "instead of <FILE_PREFIX>_indicators.jsonl")
parser.add_argument("--start-line", type=int, default=0, metavar="N",
                    help="resume a run that stopped before the end: N = second-to-last 'Line N' displayed. "
                         "Default 0")
parser.add_argument("--batch-size", type=int, default=None, metavar="N",
                    help="distinct STIX objects per bundle. Default: BATCH_SIZE of config.py")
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
    Identity,
    Indicator,
    IntrusionSet,
    Location,
    Malware,
    OpenCTIApiClient,
    OpenCTIConnector,
    StixCoreRelationship,
    StixSightingRelationship,
)

try:  # OpenCTI-specific User-Agent observable (missing from older pycti versions)
    from pycti import CustomObservableUserAgent  # noqa: E402
except ImportError:
    CustomObservableUserAgent = None

DRY_RUN = config.DRY_RUN if args.dry_run is None else args.dry_run
START_LINE = args.start_line
BATCH_SIZE = args.batch_size or config.BATCH_SIZE   # distinct STIX objects per bundle (a repeated object counts once)

# OpenCTI connection (config.py)
# author_name: author (created_by) of the indicators and observables without ThreatQ source (otherwise the author is
# the first ThreatQ source of the indicator), and connector name "<author_name> ThreatQ Import"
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
path = os.path.join(JSON_DIR, FILE_PREFIX + ("_indicators_expired.jsonl" if args.expired else "_indicators.jsonl"))

# Import scope
#   "main"         = observables
#   "indicator"    = indicators
#   "relationship" = based-on relationship indicator -> observable
#   "actor"        = intrusion sets ("adversaries" field and "Actor" attribute)
#   "malware"      = linked Malware objects ("malwares" field), raw ThreatQ name
#   "country"      = countries ("Location Country" attribute), linked to the IP observable by located-at
# Optional: "city", "asn", "sighting"
import_tags = ["main", "indicator", "relationship", "actor", "malware", "country"]

SCORE_FACTOR = 10          # ThreatQ score 0-10 -> OpenCTI 0-100
SCORE_ZERO_IS_EMPTY = True # True: score 0 = no score sent, OpenCTI applies its default score
                           # False: score 0 sent (risk of immediate revocation by the decay)
                           # The "Score" attribute (already on 0-100) takes precedence
MAX_REFS = 20              # maximum number of "Reference" external references (URL) per indicator
SOURCE_LABEL = "Source: {}"  # label of each ThreatQ source after the first one (the first one is the author)
DEFAULT_CONFIDENCE = 50
MAX_LINKED = 15            # maximum number of intrusion sets and malwares linked per indicator
MAX_ADVERSARIES = 4        # beyond N intrusion sets on an indicator, no link to the intrusion sets
                           # (context of a report copied onto each indicator). 0 = no limit
MAX_RETRIES = 8            # attempts per bundle on error (504, network drop...)
RETRY_WAIT = 30            # wait in seconds: 30, 60, 90... (capped at 300), about 18 min in total
PROGRESS_EVERY = 1000      # one progress line every N lines, with the rate and the estimated time left
REPEAT_EXAMPLES = 5        # repeated messages (unsupported type, attribute ignored): first N logged per kind
DATE_FMT = "%Y-%m-%dT%H:%M:%SZ"

# ThreatQ types -> (STIX class, OpenCTI type, pattern path, STIX property that receives the value)
TYPES = {
    "IP Address": (stix2.IPv4Address, "IPv4-Addr", "ipv4-addr:value", "value"),
    "IPv6 Address": (stix2.IPv6Address, "IPv6-Addr", "ipv6-addr:value", "value"),
    "FQDN": (stix2.DomainName, "Domain-Name", "domain-name:value", "value"),
    "URL": (stix2.URL, "Url", "url:value", "value"),
    "Email Address": (stix2.EmailAddress, "Email-Addr", "email-addr:value", "value"),
    "Filename": (stix2.File, "StixFile", "file:name", "name"),
    "Email Attachment": (stix2.File, "StixFile", "file:name", "name"),  # attachment name
    "Email Subject": (stix2.EmailMessage, "Email-Message", "email-message:subject", "subject"),
    "Registry Key": (stix2.WindowsRegistryKey, "Windows-Registry-Key", "windows-registry-key:key", "key"),
    "Mutex": (stix2.Mutex, "Mutex", "mutex:name", "name"),
    "User-agent": (CustomObservableUserAgent, "User-Agent", "user-agent:value", "value"),  # OpenCTI-specific observable
}
if CustomObservableUserAgent is None:
    del TYPES["User-agent"]  # pycti too old: User-agents are counted as "unsupported type"
# ThreatQ hash types -> STIX algorithm (ThreatQ "Fuzzy Hash" = ssdeep)
HASHES = {"MD5": "MD5", "SHA-1": "SHA-1", "SHA-256": "SHA-256", "SHA-512": "SHA-512", "Fuzzy Hash": "SSDEEP"}

# ThreatQ attributes -> labels "prefix:value" (None = no prefix). {} = no label from the attributes
LABEL_ATTRIBUTES = {
    "Malware Category": "malware-category",
    "Category": "category",
    "Tactic": "tactic",
    "Threat Type": "threat-type",
    "Target Sector": "target-sector",
    "Target Geography": "target-geography",
    "Target OS": "target-os",
    "Label": None,
    "Malware Family": None,  # raw value as label, no Malware object created
    "Bot Name": None,        # raw value as label, no Malware object created
}
# Also read: "Actor", "TLP", "Reference" (URL), "Confidence Level" / "Confidence", "Score" (0-100),
# COUNTRY_ATTRIBUTES. Other attributes are ignored.

# Countries: attributes read (IP only) and ignored values
COUNTRY_ATTRIBUTES = ("Location Country", "Country")
COUNTRY_SKIP = {"none", "unknown", "n/a", "-"}
# Countries spelled in several ways: config.py
COUNTRY_RENAME = config.COUNTRY_RENAME

# Adversaries spelled in several ways: config.py (shared with JSONtoOCTI_Objects.py)
ADVERSARY_RENAME = config.ADVERSARY_RENAME

# ThreatQ TLP -> STIX marking, DEFAULT_TLP if missing
# Priority: the TLP attribute of the indicator, then the TLP of the sources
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

# ThreatQ text confidence -> 0-100
CONFIDENCE_WORDS = {"high": 85, "medium": 50, "low": 15}

# ThreatQ status -> handling in OpenCTI
#   "active"       = normal indicator, usable for detection (x_opencti_detection = True)
#   "no_detection" = imported indicator, but not pushed to detection tools
#   "revoked"      = indicator imported as revoked (history kept, no longer considered active)
#   "skip"         = line not imported at all
STATUS_POLICY = {
    "Active": "active",
    "Expired": "revoked",
    "Indirect": "no_detection",
    "Review": "no_detection",
}
DEFAULT_STATUS_POLICY = "no_detection"   # missing or unknown status


# Utilities

repeats = Counter()   # repeated messages, by kind: the first REPEAT_EXAMPLES are logged, the total in the summary


def log_repeated(kind_key, msg):
    """Logs a repeated message: the first REPEAT_EXAMPLES of its kind only, every one is counted."""
    repeats[kind_key] += 1
    if repeats[kind_key] < REPEAT_EXAMPLES:
        log(msg)
    elif repeats[kind_key] == REPEAT_EXAMPLES:
        log(msg + " (next ones of this kind: counted, not logged, total in the summary)")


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
stats["indicators linked to at least 1 malware object"] = 0  # always displayed: 0 = no indicator -> malware link
sent_by_type = Counter()   # objects sent, by type (an object present in several bundles is counted in each)
author_ids = set()         # STIX IDs of the authors (first source of each line), shown apart in the recap


def to_utc(value):
    """ThreatQ date -> UTC datetime without timezone (avoids comparing dates with and without timezone).
    ISO dates (written by the extraction) are read by fromisoformat, fast. Other formats (free text attributes
    such as First Seen): dateutil, slower."""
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


def to_score(value):
    """ThreatQ score -> integer 0-100, or None if missing, unreadable, or equal to 0 with SCORE_ZERO_IS_EMPTY."""
    try:
        s = float(value)
    except (TypeError, ValueError):
        return None
    if s == 0 and SCORE_ZERO_IS_EMPTY:
        return None
    return max(0, min(100, int(s * SCORE_FACTOR)))


def to_conf(value):
    """ThreatQ confidence (number or High/Medium/Low) -> integer 0-100."""
    try:
        return max(0, min(100, int(float(value))))
    except (TypeError, ValueError):
        return CONFIDENCE_WORDS.get(str(value).strip().lower(), DEFAULT_CONFIDENCE)


def esc(value):
    """Escapes the backslash and the apostrophe to get a valid STIX pattern."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def first_source_name(sources):
    for s in sources or []:
        if s.get("name"):
            return s["name"]
    return None


def rel(rel_type, source_id, target_id):
    return stix2.Relationship(
        id=StixCoreRelationship.generate_id(rel_type, source_id, target_id),
        relationship_type=rel_type,
        source_ref=source_id,
        target_ref=target_id,
    )


# Conversion of a ThreatQ line into STIX objects

def process_line(data):
    """Returns (entities, relationships). Returns ([], []) if the type is not supported or if the status is "skip".
    Raises an exception if the line is invalid (it is then logged and ignored)."""
    ents, rels = [], []

    value = str(data["value"]).strip()
    ioc_type = data["type"]
    sources = data.get("sources") or []
    attributes = data.get("attributes") or []
    tags = [str(t) for t in (data.get("tags") or []) if t]
    score = to_score(data.get("score"))
    # TLP: indicator attribute if present (and known), otherwise TLP of the sources
    src_marking = TLP.get(str(data.get("tlp") or "").strip().upper(), DEFAULT_TLP)
    marking = TLP.get(str(data.get("tlp_attribute") or "").strip().upper(), src_marking)
    created = to_utc(data["created_at"])
    modified = max(created, to_utc(data.get("updated_at") or data["created_at"]))

    # ThreatQ status: line silently ignored if "skip" (no log per line, the final summary counts them)
    policy = STATUS_POLICY.get(str(data.get("status") or ""), DEFAULT_STATUS_POLICY)
    if policy == "skip":
        return [], []

    # Unsupported type: the whole line is ignored
    if ioc_type not in TYPES and ioc_type not in HASHES:
        log_repeated(f"unsupported type {ioc_type} (lines ignored)", f"[ERROR] Unsupported type: {ioc_type} ({value})")
        return [], []

    if marking is not src_marking:
        stats["indicators whose TLP comes from the attribute (different from the sources)"] += 1

    # Author: first ThreatQ source of the line, otherwise author_name (added to the bundle in all cases)
    line_author = first_source_name(sources) or author_name
    author = stix2.Identity(
        id=Identity.generate_id(line_author, "organization"),
        name=line_author,
        identity_class="organization",
    )
    ents.append(author)
    author_ids.add(author.id)

    # Other ThreatQ sources (the first one is the author): labels "Source: <name>" (SOURCE_LABEL), on the indicator
    # and on the observable. No external reference per source
    source_labels = 0
    for s in sources:
        src = str(s.get("name") or "").strip()
        if not src or src == line_author:
            continue
        label = SOURCE_LABEL.format(src)
        if label not in tags:
            tags.append(label)
            source_labels += 1
    if source_labels:
        stats["indicators with \"Source:\" labels (sources after the first one)"] += 1

    # External references: "Reference" attribute only (URL specific to the indicator)
    external_references = []

    # ThreatQ attributes
    confidence = DEFAULT_CONFIDENCE
    intrusion_sets = []
    adversary_names = [str(n).strip() for n in (data.get("adversaries") or []) if n]
    malwares = []
    city = None
    countries = []
    sightings = {}
    first_seen = None
    ref_urls = set()

    for attribute in attributes:
        name = attribute.get("name")
        val = attribute.get("value")
        if val is None or str(val).strip() == "":
            continue
        val = str(val).strip()
        try:
            if name in ("Confidence Level", "Confidence"):
                confidence = to_conf(val)

            elif name == "Score":
                # Attribute already on 0-100: no SCORE_FACTOR
                score = max(0, min(100, int(float(val))))

            elif name in LABEL_ATTRIBUTES:
                prefix = LABEL_ATTRIBUTES[name]
                label = f"{prefix}:{val}" if prefix else val
                if label not in tags:
                    tags.append(label)

            elif name == "Reference":
                if (
                    val.lower().startswith(("http://", "https://"))
                    and val not in ref_urls
                    and len(ref_urls) < MAX_REFS
                ):
                    ref_urls.add(val)
                    external_references.append(
                        stix2.ExternalReference(source_name=urlparse(val).netloc or "Reference", url=val)
                    )

            elif "sighting" in import_tags and name == "Event Count":
                src = first_source_name(attribute.get("sources")) or line_author
                sightings[src] = sightings.get(src, 0) + int(float(val))

            elif name == "First Seen":
                d = to_utc(val)
                if first_seen is None or d < first_seen:
                    first_seen = d

            elif "asn" in import_tags and name == "ASN":
                asn = stix2.AutonomousSystem(number=int(val.upper().replace("AS", "")))
                ents.append(asn)

            elif "city" in import_tags and name == "City":
                city = stix2.Location(
                    id=Location.generate_id(val, "City"),
                    name=val,
                    country="N/A",
                    custom_properties={"x_opencti_location_type": "City"},
                )
                ents.append(city)

            elif (
                "country" in import_tags
                and name in COUNTRY_ATTRIBUTES
                and ioc_type in ("IP Address", "IPv6 Address")  # located-at from an IP only
                and val.lower() not in COUNTRY_SKIP
            ):
                val = COUNTRY_RENAME.get(val, val)
                if len(countries) < MAX_LINKED and val not in [c.name for c in countries]:
                    country = stix2.Location(
                        id=Location.generate_id(val, "Country"),
                        name=val,
                        country=val,
                        custom_properties={"x_opencti_location_type": "Country"},
                    )
                    countries.append(country)
                    ents.append(country)

            elif "actor" in import_tags and name == "Actor" and val.lower() != "unknown":
                adversary_names.append(val)

        except Exception as e:
            log_repeated(f"attribute {name} ignored (unreadable value)",
                         f"[WARNING] Attribute ignored for {value} ({name} = {val}): {e}")

    # Intrusion sets: "adversaries" field + "Actor" attribute, after ADVERSARY_RENAME, without duplicates
    # Beyond MAX_ADVERSARIES: no intrusion set nor link for this indicator
    if "actor" in import_tags:
        for adv in adversary_names:
            adv = ADVERSARY_RENAME.get(adv, adv)
            if adv and adv.lower() != "unknown" and adv not in [i.name for i in intrusion_sets]:
                intrusion_sets.append(stix2.IntrusionSet(id=IntrusionSet.generate_id(adv), name=adv))
        if MAX_ADVERSARIES and len(intrusion_sets) > MAX_ADVERSARIES:
            stats[f"indicators without intrusion set link (more than {MAX_ADVERSARIES} adversaries)"] += 1
            intrusion_sets = []
        intrusion_sets = intrusion_sets[:MAX_LINKED]
        if intrusion_sets:
            stats["indicators linked to at least 1 intrusion set"] += 1
        ents.extend(intrusion_sets)

    # Malwares: "malwares" field (ThreatQ Malware objects linked to the indicator), raw name, without duplicates
    # The "Malware Family" / "Bot Name" attributes create no object: they become labels (LABEL_ATTRIBUTES)
    if "malware" in import_tags:
        for mw in (data.get("malwares") or []):
            mw = str(mw).strip()
            if mw and mw not in [m.name for m in malwares]:
                malwares.append(stix2.Malware(id=Malware.generate_id(mw), name=mw, is_family=True))
        malwares = malwares[:MAX_LINKED]
        if malwares:
            stats["indicators linked to at least 1 malware object"] += 1
        ents.extend(malwares)

    # Observable and pattern
    # OpenCTI properties on the observable (x_opencti_* connector convention)
    obs_props = {"x_opencti_created_by_ref": author.id}
    if score is not None:
        obs_props["x_opencti_score"] = score
    if tags:
        obs_props["x_opencti_labels"] = tags
    if external_references:
        obs_props["x_opencti_external_references"] = external_references

    if ioc_type in TYPES:
        cls, main_type, pattern_path, prop = TYPES[ioc_type]
        extra = {"is_multipart": False} if cls is stix2.EmailMessage else {}  # mandatory field in STIX
        observable = cls(
            **{prop: value},
            **extra,
            object_marking_refs=[marking.id],
            custom_properties=obs_props,
        )
        pattern = f"[{pattern_path} = '{esc(value)}']"
    else:
        algo = HASHES[ioc_type]
        observable = stix2.File(
            hashes={algo: value},
            object_marking_refs=[marking.id],
            custom_properties=obs_props,
        )
        main_type = "StixFile"
        pattern = f"[file:hashes.'{algo}' = '{esc(value)}']"

    # Indicator (None if creation fails: no relationship then points to a ghost indicator)
    # valid_from: today's date (add valid_from=fmt(created) to keep the ThreatQ date)
    indicator = None
    try:
        ind_props = {
            "x_opencti_main_observable_type": main_type,
            "x_opencti_detection": policy == "active",
        }
        if score is not None:
            ind_props["x_opencti_score"] = score
        kwargs = dict(
            id=Indicator.generate_id(pattern),
            name=value,
            created_by_ref=author.id,
            confidence=confidence,
            pattern_type="stix",
            pattern=pattern,
            created=fmt(created),
            modified=fmt(modified),
            object_marking_refs=[marking.id],
            custom_properties=ind_props,
        )
        if tags:
            kwargs["labels"] = tags
        if external_references:
            kwargs["external_references"] = external_references
        if policy == "revoked":
            kwargs["revoked"] = True
        indicator = stix2.Indicator(**kwargs)
    except Exception as e:
        log(f"[ERROR] Indicator not generated for {value}: {e}")
        indicator = None

    # What actually goes into the bundle
    with_obs = "main" in import_tags
    with_ind = indicator is not None and "indicator" in import_tags

    if with_obs:
        ents.append(observable)
    if with_ind:
        ents.append(indicator)

    # Relationships
    linked = intrusion_sets + malwares
    if with_obs and main_type in ("IPv4-Addr", "IPv6-Addr"):
        if city is not None:
            rels.append(rel("located-at", observable.id, city.id))
        for c in countries:
            rels.append(rel("located-at", observable.id, c.id))
    if with_ind:
        for target in linked:
            rels.append(rel("indicates", indicator.id, target.id))
        if with_obs and "relationship" in import_tags:
            rels.append(rel("based-on", indicator.id, observable.id))
    if city is not None and countries:
        rels.append(rel("located-at", city.id, countries[0].id))

    # Sightings (only if "sighting" is in import_tags)
    if sightings:
        if first_seen is None:
            first_seen = created
        fs = fmt(first_seen)
        for src, count in sightings.items():
            org = stix2.Identity(
                id=Identity.generate_id(src, "organization"),
                name=src,
                identity_class="organization",
            )
            ents.append(org)
            if with_ind:
                rels.append(
                    stix2.Sighting(
                        id=StixSightingRelationship.generate_id(indicator.id, org.id, fs),
                        sighting_of_ref=indicator.id,
                        where_sighted_refs=[org.id],
                        created_by_ref=org.id,
                        count=count,
                        first_seen=fs,
                        object_marking_refs=[marking.id],
                    )
                )
            if with_obs:
                # Sighting on the observable: dummy sighting_of_ref required by STIX,
                # the real target is carried by x_opencti_sighting_of_ref (OpenCTI convention)
                rels.append(
                    stix2.Sighting(
                        id=StixSightingRelationship.generate_id(observable.id, org.id, fs),
                        sighting_of_ref="indicator--7eac24ff-8131-4400-9e56-cc8fe2c65078",
                        where_sighted_refs=[org.id],
                        created_by_ref=org.id,
                        count=1,
                        first_seen=fs,
                        object_marking_refs=[marking.id],
                        custom_properties={"x_opencti_sighting_of_ref": observable.id},
                    )
                )

    return ents, rels


# Connection to OpenCTI and connector registration (not in DRY_RUN)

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
log("[INFO] Mode " + ("DRY_RUN (nothing sent)" if DRY_RUN else "IMPORT") + f": {path}")

# Current batch: STIX ID -> object (an object repeated in the batch is sent once)
bundle_entities = {}
bundle_relationships = {}
bundles = 0   # number of bundles sent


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
                    "Resume with --start-line N, N = second-to-last 'Line N' displayed."
                ) from e
            wait = min(RETRY_WAIT * attempt, 300)
            msg = " ".join(str(e).split())[:120]
            log(f"[WARNING] Sending failed (attempt {attempt}/{MAX_RETRIES}): {msg} -> retrying in {wait} s")
            time.sleep(wait)


def kind(o):
    """Type shown in the recap: STIX type, with the author role, the relationship type, the location type, revoked."""
    if o.id in author_ids:
        return "identity (author)"
    if o.type == "relationship":
        return f"relationship ({o.relationship_type})"
    if o.type == "location":
        return f"location ({o.get('x_opencti_location_type', '')})"
    if o.type == "indicator":
        return "indicator (revoked)" if o.get("revoked") else "indicator"
    return o.type


def flush():
    """Sends the current batch (outside DRY_RUN), then empties it. Returns its number of objects."""
    global bundles
    if not bundle_entities and not bundle_relationships:
        return 0
    rels = list(bundle_relationships.values())
    shuffle(rels)
    objects = list(bundle_entities.values()) + rels
    bundle = stix2.Bundle(objects=objects, allow_custom=True).serialize()
    if not DRY_RUN:
        send_with_retry(bundle)
    for o in objects:
        sent_by_type[kind(o)] += 1
    bundles += 1
    bundle_entities.clear()
    bundle_relationships.clear()
    return len(objects)


# Main loop

with open(path, "rb") as fb:
    total_lines = sum(1 for _ in fb)
log(f"[INFO] {total_lines} lines in {path}, starting at line {START_LINE}")

processed = 0
skipped = 0
errors = 0
sent = 0
statuses = Counter()   # ThreatQ statuses read, to check the file scope
started = time.time()

with open(path, "r", encoding="utf-8") as f:
    for current_line, line in enumerate(f):
        # Resume: lines before START_LINE are neither parsed nor logged
        if current_line < START_LINE:
            continue
        if current_line % PROGRESS_EVERY == 0:
            log(f"[INFO] Line {current_line} / {total_lines}"
                + progress(current_line - START_LINE, total_lines - current_line, started))
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            statuses[str(data.get("status"))] += 1
            ents, rels = process_line(data)
        except Exception as e:
            errors += 1
            log(f"[ERROR] Line {current_line} ignored: {e}")
            continue
        if not ents:
            skipped += 1
            continue
        processed += 1
        # A line is added to the batch only once fully built
        # Distinct objects only: an object already in the batch is neither counted nor sent twice
        for o in ents:
            bundle_entities.setdefault(o.id, o)
        for o in rels:
            bundle_relationships.setdefault(o.id, o)
        if len(bundle_entities) + len(bundle_relationships) >= BATCH_SIZE:
            sent += flush()

# Last batch (fewer than BATCH_SIZE objects)
sent += flush()

word = "ready (not sent)" if DRY_RUN else "sent"
log(
    f"[INFO] Done: {processed} lines {word}, {skipped} ignored (unsupported type or skip status), "
    f"{errors} in error, {sent} STIX objects {word}"
)
log(f"[INFO] {bundles} bundles {word}. Objects " + ("" if DRY_RUN else "sent ")
    + "by type (an object present in several bundles is counted in each):")
for k, v in sent_by_type.most_common():
    log(f"[INFO]   {v:>9}  {k}")
# Scope check: no Expired in <FILE_PREFIX>_indicators.jsonl, only Expired in <FILE_PREFIX>_indicators_expired.jsonl
log("[INFO] ThreatQ statuses read since START_LINE -> STATUS_POLICY handling:")
for s, k in statuses.most_common():
    log(f"[INFO]   {k:>9}  {s} -> {STATUS_POLICY.get(s, DEFAULT_STATUS_POLICY)}")
for k, v in stats.items():
    log(f"[INFO] {k}: {v}")
if repeats:
    log(f"[WARNING] Repeated messages (only the first {REPEAT_EXAMPLES} of each kind were logged):")
    for k, v in repeats.most_common():
        log(f"[WARNING]   {v:>9}  {k}")
