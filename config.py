# Configuration of the TQtoOCTI scripts: the only file to fill in.
# Replace every CHANGEME.
# Run options (dry run, import, resume line, test limit...) are passed on the command line:
#   python3 <script>.py --help

# ThreatQ database (TQtoJSON_*.py)
# Local copy in Docker (see the README): host "127.0.0.1", port 3306, user "root"
DB = dict(
    host="127.0.0.1",
    port=3306,
    user="CHANGEME",
    password="CHANGEME",
    database="CHANGEME",
)

# OpenCTI instance (JSONtoOCTI_*.py)
OPENCTI_URL = "CHANGEME"         # e.g. "https://opencti.example.com"
OPENCTI_TOKEN = "CHANGEME"       # API token of a dedicated user (Connectors group, Connector role)
CONNECTOR_ID = "CHANGEME"        # unique UUID: python3 -c "import uuid; print(uuid.uuid4())"
OPENCTI_SSL_VERIFY = True        # False: the certificate of OpenCTI is not checked (self-signed or internal certificate)
# Organization name: author (created_by) of the imported objects
# and name of the connector in OpenCTI: "<AUTHOR_NAME> ThreatQ Import"
AUTHOR_NAME = "CHANGEME"

# Files and folders (relative paths start from the project folder, where the scripts are run)
FILE_PREFIX = "CHANGEME"         # prefix of the JSON Lines and CSV files: <FILE_PREFIX>_<type>.jsonl
JSON_DIR = "JSON"                # JSON Lines files, created by the extraction if missing
OUTPUT_DIR = "OUTPUTS"           # log of each run and CSV report, created if missing
LOG_TO_FILE = True               # False: no log file
# Full path of the copy of the ThreatQ attachment storage (JSONtoOCTI_Files.py), "~" not accepted
# e.g. "/var/log/threatq" -> /var/log/threatq/5/c/62c3ce0f08db7de4f2441cc67b68b1
FILES_DIR = "CHANGEME"

# Source filter of the extraction (TQtoJSON_*.py), per object_definitions code: a listed type only exports the
# objects having one of these ThreatQ sources, with the content of these sources only. {} = no filter
# "indicator": TQtoJSON_Indicators.py, the other codes (e.g. "vulnerability"): TQtoJSON_Objects.py
# e.g. {"vulnerability": ["<ThreatQ source name>"]}
SOURCE_FILTER = {}

# Names spelled in several ways (JSONtoOCTI_*.py): {"ThreatQ name": "name kept in OpenCTI"}
ADVERSARY_RENAME = {
    # "APT 29": "APT29",
}
COUNTRY_RENAME = {
    # "Russian Federation": "Russia",
}

# Default run options (JSONtoOCTI_*.py), overridden on the command line
DRY_RUN = True       # True: nothing is sent unless --import. False: real import unless --dry-run
BATCH_SIZE = 1000    # distinct STIX objects per bundle, --batch-size N (lower it, e.g. 750, if 504 errors repeat)
CHECK_SIZE = True    # JSONtoOCTI_Files.py: size check of the files, --no-check-size to skip it
CHECK_HASH = True    # JSONtoOCTI_Files.py: hash check of the files, --no-check-hash to skip it
