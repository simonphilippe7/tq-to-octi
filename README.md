# TQtoOCTI: ThreatQ to OpenCTI migration

Python scripts to migrate a **ThreatQuotient (ThreatQ)** database to **OpenCTI**, in two stages:

1. **Extraction** (`TQtoJSON_*.py`): read-only queries on the ThreatQ MariaDB database, written to JSON Lines files.
2. **Ingestion** (`JSONtoOCTI_*.py`): the JSON Lines files are converted to STIX 2.1 and sent to OpenCTI through its HTTPS API (pycti, no RabbitMQ).

STIX IDs are deterministic: running a step again updates the objects, it never creates duplicates.

French version: [README.fr.md](README.fr.md)

## Contents

- [What is migrated](#what-is-migrated)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Optional: working without access to the ThreatQ database](#optional-working-without-access-to-the-threatq-database)
- [Before you start: the OpenCTI instance](#before-you-start-the-opencti-instance)
- [Configuration](#configuration)
- [Migration steps](#migration-steps)
- [The OUTPUTS folder: logs and report](#the-outputs-folder-logs-and-report)
- [Troubleshooting](#troubleshooting)

## What is migrated

| ThreatQ | OpenCTI | Scripts |
|---|---|---|
| Indicators (not Expired) | Indicator + Observable (`based-on`), `indicates` Malware / Intrusion Set, IP `located-at` Country | `TQtoJSON_Indicators.py`, `JSONtoOCTI_Indicators.py` |
| Indicators with status Expired | Revoked indicators | same scripts, `--expired` |
| Identities | Organizations | `TQtoJSON_Objects.py`, `JSONtoOCTI_Objects.py` |
| Adversaries | Intrusion Sets | same |
| Attack patterns | Linked to the existing MITRE ATT&CK attack patterns by their ID (`Txxxx`) | same |
| Malware | Malware (raw ThreatQ name), `uses` attack pattern | same |
| Signatures (YARA) | YARA indicators | same |
| Incidents | Incidents, `targets` organization, `attributed-to` intrusion set | same |
| Vulnerabilities | CVE with labels, URL external references and TLP only (never description nor CVSS) | same |
| Events | Reports, with their linked objects | same |
| Attachments | One report per file, the file attached under its original name | `TQtoJSON_Objects.py`, `JSONtoOCTI_Files.py` |
| Campaigns, courses of action | Not migrated | |

Main rules:

- **Author:** the first (oldest) source of each indicator, otherwise `AUTHOR_NAME`. `AUTHOR_NAME` for all the other objects, except the attack patterns (they keep the MITRE author).
- **Sources:** one label `Source: <name>` per ThreatQ source. Indicators: the sources after the first one (the first one is the author), on the indicator and its observable. Other objects and attachments: all their sources, except a source named `AUTHOR_NAME` (already the author). No external reference per source: a reference shared by many objects slows down the ingestion. All the objects keep their URL external references (`Reference` attribute).
- **TLP:** the most restrictive TLP of the sources, unless the object has a TLP attribute (vulnerabilities: the most restrictive of both). `TLP:AMBER+STRICT` is supported.
- **Labels:** the ThreatQ tags, the attributes listed in `LABEL_ATTRIBUTES` (`prefix:value`) and the sources (`Source: <name>`).
- **Data as is:** no cleaning nor normalization, except `ADVERSARY_RENAME` and `COUNTRY_RENAME`.

## Repository layout

```
TQtoOCTI/
├── README.md                     this page (English)
├── README.fr.md                  French version
├── .gitignore                    files never published: JSON/, OUTPUTS/, SQL exports, Python cache
├── config.py                     configuration, delivered with CHANGEME (see Configuration)
├── TQtoJSON_Indicators.py        ThreatQ indicators  -> JSON/<PREFIX>_indicators*.jsonl
├── TQtoJSON_Objects.py           other ThreatQ objects -> JSON/<PREFIX>_<type>.jsonl
├── JSONtoOCTI_Indicators.py      JSON/<PREFIX>_indicators*.jsonl -> OpenCTI
├── JSONtoOCTI_Objects.py         JSON/<PREFIX>_<type>.jsonl -> OpenCTI (+ attack pattern check)
├── JSONtoOCTI_Files.py           JSON/<PREFIX>_files.jsonl + attachment files on disk -> OpenCTI
├── JSON/                         JSON Lines files, created by the extraction (not versioned)
└── OUTPUTS/                      logs and CSV report, created by the scripts (not versioned)
```

`<PREFIX>` is the value of `FILE_PREFIX`. All the scripts are run **from this folder**.

## Requirements

**Extraction machine** (`TQtoJSON_*.py`): reaches the ThreatQ database, or a copy of it (see [Optional: working without access to the ThreatQ database](#optional-working-without-access-to-the-threatq-database)).

- Python 3.6 or later, and PyMySQL: `python3 -m pip install --user "PyMySQL==1.0.2"` (last version for Python 3.6; any recent version from Python 3.7).
  - Offline: `pip3 download "PyMySQL==1.0.2" --no-deps -d wheels` on another machine, copy the `.whl`, then `python3 -m pip install --user PyMySQL-1.0.2-py3-none-any.whl`.
  - `No module named pip`: install the `python3-pip` system package.
- MariaDB 10.5 or later on the database server: see [step 0](#0-check-the-database-server). A latin1 default character set is handled.
- With Python 3.6, keep `PYTHONIOENCODING=utf-8` in front of the commands (already in the commands below): otherwise an accented name can stop the script in a non-UTF-8 terminal.
- Several GB of free disk space. Run the extraction outside working hours or on a copy: it reads the whole database (several hours for the indicators).

**Ingestion machine** (`JSONtoOCTI_*.py`): reaches the OpenCTI instance.

- Python 3.10 or later (tested with 3.12)
- `pip install stix2 python-dateutil "pycti==<exact version of the OpenCTI instance>"`

**Both machines:** a filled `config.py` next to the scripts (see [Configuration](#configuration)). Copy the `JSON/` files produced by the extraction to the ingestion machine. `python3 <script>.py --help` works without `config.py`, PyMySQL or pycti: useful to check a new machine.

## Optional: working without access to the ThreatQ database

The ThreatQ administrator exports the database to an SQL file, which is loaded into any MariaDB server (10.5 or later) the extraction machine can reach: a local installation, a virtual machine, an existing database server... The extraction scripts then read this copy, the rest does not change. Docker is used below as an example, as one simple way to do it.

**Export** (on the ThreatQ server; `mysqldump` if `mariadb-dump` does not exist):

```bash
mariadb-dump -u <user> -p --single-transaction <database> | gzip > threatq_dump.sql.gz
```

`--single-transaction` does not lock the tables: ThreatQ keeps running. Also ask for the database name, the result of `SELECT VERSION();` and, if the attachments are migrated (step 9), a copy of the attachment storage folder.

**Load:** use the MariaDB version given by `SELECT VERSION();` (same behaviour as the source). On an existing MariaDB server, create the database, then load the export with `gunzip -c threatq_dump.sql.gz | mariadb -u <user> -p <database>`.

**Example with Docker** (e.g. `mariadb:10.5`):

```bash
# MariaDB, reachable from this machine only
docker network create tq
docker run -d --name mariadb --network tq \
  -e MARIADB_ROOT_PASSWORD=<password> \
  -p 127.0.0.1:3306:3306 -v tq_mariadb:/var/lib/mysql \
  mariadb:10.5 --max-allowed-packet=1G
docker logs -f mariadb    # wait for the last "ready for connections", then Ctrl+C

# Create the database and load the export (long on a full database)
docker exec -i mariadb mariadb -uroot -p<password> -e "CREATE DATABASE <database>"
gunzip -c threatq_dump.sql.gz | docker exec -i mariadb mariadb -uroot -p<password> <database>

# Optional: phpMyAdmin to browse the tables, on http://localhost:8080 (user root)
docker run -d --name phpmyadmin --network tq -e PMA_HOST=mariadb -p 127.0.0.1:8080:80 phpmyadmin
```

- Load the export on the command line, not with phpMyAdmin (size limit). To see the progress: `pv threatq_dump.sql.gz | gunzip | docker exec -i mariadb mariadb -uroot -p<password> <database>`.
- Whatever the server, keep the copy unreachable from the network: it holds customer data (in the example, the ports are bound to `127.0.0.1`).
- Error `The user specified as a definer ('<user>'@'localhost') does not exist`: create this user on the server, `CREATE USER IF NOT EXISTS '<user>'@'localhost'` (with Docker: `docker exec -i mariadb mariadb -uroot -p<password> -e "..."`).
- The data stays in the `tq_mariadb` volume after `docker stop` / `docker start`.

**Use:** in `config.py`, `DB` = the connection settings of the copy (Docker example: `127.0.0.1`, port `3306`, user `root`). Step 0: run the checks on the copy (Docker example: `docker exec -it mariadb mariadb -uroot -p <database>`). Step 9: `FILES_DIR` = copy of the storage folder. At the end of the migration, delete the copy and the export file (Docker example: `docker rm -f phpmyadmin mariadb`, `docker volume rm tq_mariadb`, `docker network rm tq`).

## Before you start: the OpenCTI instance

| Prerequisite | Required | Why |
|---|---|---|
| **MITRE ATT&CK connector**, run completely | **Yes**, before step 5 | The attack patterns are sent as minimal objects and merge with the MITRE techniques, which keep their description and author. Without them, the import creates attack patterns without description, and the check reports them all as `NOT_FOUND` |
| **CVE connector** (NVD) | Recommended before step 5, if vulnerabilities are migrated | The CVEs only carry labels, references and TLP, and merge by name with the existing CVE |
| Dedicated user and API token | Yes | Connectors group, Connector role |
| `CONNECTOR_ID` | Yes | Unique UUID: `python3 -c "import uuid; print(uuid.uuid4())"`, set once in `config.py` |

> Not verified: how OpenCTI merges an existing CVE with the CVE sent by the scripts (marking, author, confidence). Check it on a test instance first.

## Configuration

All the settings are in `config.py`, read by the five scripts. Run options are passed on the command line: nothing to edit in the scripts between two runs.

### The config.py file (once)

Replace every `CHANGEME`:

| Variable | Used by | Meaning |
|---|---|---|
| `DB` | `TQtoJSON_*.py` | Database access: `host`, `port`, `user`, `password`, `database` |
| `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` | `JSONtoOCTI_*.py` | OpenCTI connection |
| `OPENCTI_SSL_VERIFY` | `JSONtoOCTI_*.py` | `True` (delivered). `False` for a self-signed or internal certificate (one `[WARNING]` line at the connection) |
| `AUTHOR_NAME` | `JSONtoOCTI_*.py` | Author of the objects and connector name (`<AUTHOR_NAME> ThreatQ Import`) |
| `FILE_PREFIX` | all | Prefix of the files: `<PREFIX>_<type>.jsonl` |
| `JSON_DIR`, `OUTPUT_DIR` | all | `JSON` and `OUTPUTS` folders, created if missing |
| `LOG_TO_FILE` | all | `False`: no log file |
| `FILES_DIR` | `JSONtoOCTI_Files.py` | Full path of the copy of the attachment storage (see [step 9](#9-ingest-the-attachments)) |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Per type: only the objects of these sources, with their content only, e.g. `{"vulnerability": ["<source name>"]}`. Key `"indicator"`: `TQtoJSON_Indicators.py`. `{}` (delivered): no filter |
| `ADVERSARY_RENAME`, `COUNTRY_RENAME` | `JSONtoOCTI_*.py` | Names spelled in several ways: `{"ThreatQ name": "name kept"}` |
| `DRY_RUN` | `JSONtoOCTI_*.py` | Run mode, normally set here: `True` (delivered) dry run, `False` real import. `--import` / `--dry-run` override it for one run |
| `BATCH_SIZE` | `JSONtoOCTI_Indicators.py`, `JSONtoOCTI_Objects.py` | Distinct STIX objects per bundle (`1000`). Lower it (e.g. `750`) if `504` errors repeat |
| `CHECK_SIZE`, `CHECK_HASH` | `JSONtoOCTI_Files.py` | Size and hash checks of the attachments (`True`) |

Without `config.py` in its folder, a script stops with `[STOP] config.py not found ...`.

> **Never publish a filled `config.py`**: it holds the database password and the OpenCTI token. It is part of the repository, so `.gitignore` does not protect it: check what you commit or upload. With Git, `git update-index --skip-worktree config.py` ignores your local changes. The scripts write no `__pycache__/` folder, so no compiled copy of `config.py` is left on disk.

### Run options

`python3 <script>.py --help` lists the options of each script.

| Script | Option | Meaning |
|---|---|---|
| `TQtoJSON_Indicators.py` | `--expired` | Expired indicators only, to `<PREFIX>_indicators_expired.jsonl` |
| | `--test-limit N` | First N indicators only (test) |
| `TQtoJSON_Objects.py` | `--dry-run` | Plan only (types, tables found, volumes), nothing exported |
| | `--test-limit N` | First N objects of each type only (test) |
| | `--only CODE ...` | These types only (`object_definitions` codes shown in the plan) |
| `JSONtoOCTI_Indicators.py` | `--dry-run` / `--import` | Override `DRY_RUN` of `config.py` for this run |
| | `--expired` | Read `<PREFIX>_indicators_expired.jsonl` (imported as revoked) |
| | `--start-line N` | Resume a run that stopped before the end (see step 3) |
| | `--batch-size N` | Objects per bundle (default: `BATCH_SIZE`) |
| `JSONtoOCTI_Objects.py` | `--dry-run` / `--import` | Override `DRY_RUN` of `config.py` for this run |
| | `--only TYPE ...` | These types only: `organizations intrusion_sets attack_patterns malwares yara incidents vulnerabilities reports` |
| | `--start-line N` | Resume, applies to the first type processed (see step 5) |
| | `--test-limit N` | First N lines of each type only (test) |
| | `--with-expired` | Link the reports to the expired indicators too (step 8): sends only the reports, never an indicator |
| | `--batch-size N` | Objects per bundle (default: `BATCH_SIZE`) |
| | `--no-ap-check` | Skip the attack pattern check (see step 5) |
| `JSONtoOCTI_Files.py` | `--dry-run` / `--import` | Override `DRY_RUN` of `config.py` for this run |
| | `--start-line N` | Resume a run that stopped before the end (see step 9) |
| | `--no-check-size`, `--no-check-hash` | Skip the size / hash check of the files |

### Settings kept in the scripts

Migration logic, only changed to adapt the scripts to another ThreatQ database:

- `TQtoJSON_Objects.py`: `EXCLUDE` (types not exported), `FILE_NAMES`.
- `JSONtoOCTI_*.py`: `LABEL_ATTRIBUTES`, `SOURCE_LABEL` (label of the sources, `"Source: {}"`), `PROGRESS_EVERY`.
- `JSONtoOCTI_Indicators.py`: `STATUS_POLICY`, `import_tags`, score and confidence settings, `REPEAT_EXAMPLES`.
- `JSONtoOCTI_Objects.py`: `MITRE_AUTHOR`, `AP_LOG_TOP`, `PYCTI_LOG_LEVEL` (`"info"` to display the pycti log lines).
- `JSONtoOCTI_Files.py`: `REPORT_NAME_FIELD`, `TLP_OVERRIDE`, `CONTENT_TYPES`, `NO_TRIGGER_IMPORT`.

## Migration steps

Run every step on a test instance first, with `--test-limit` and a dry run. Every run writes its output to `OUTPUTS/` (see [Logs](#logs)). The `JSONtoOCTI_*.py` scripts run as a dry run by default: the real import needs `--import`.

| Step | Machine | Script |
|---|---|---|
| 0. Check the database server | extraction | SQL |
| 1. Database access | extraction | `config.py` |
| 2. Extract the non-revoked indicators | extraction | `TQtoJSON_Indicators.py` |
| 3. Ingest the non-revoked indicators | ingestion | `JSONtoOCTI_Indicators.py` |
| 4. Extract the other objects | extraction | `TQtoJSON_Objects.py` |
| 5. Ingest the other objects | ingestion | `JSONtoOCTI_Objects.py` |
| 6. Extract the expired indicators | extraction | `TQtoJSON_Indicators.py` |
| 7. Ingest the expired indicators | ingestion | `JSONtoOCTI_Indicators.py` |
| 8. Update the reports | ingestion | `JSONtoOCTI_Objects.py` |
| 9. Ingest the attachments | ingestion | `JSONtoOCTI_Files.py` |

### 0. Check the database server

Read-only. Connect with `mariadb -u <user> -p <database>` (or `mysql ...`; in a container: `docker exec -it <container> ...`), then:

```sql
SELECT VERSION();
SELECT JSON_ARRAYAGG(x ORDER BY x) FROM (SELECT 2 AS x UNION ALL SELECT 1) t;
```

Expected: 10.5 or later (e.g. `10.5.19-MariaDB`), and `[1,2]`. An error on the second query: do not run the extraction, the queries must be adapted. `mariadb --version` gives the client version, not the server one.

### 1. Database access

Fill the `DB` block of `config.py` with the connection settings of the ThreatQ database or of its copy.

### 2. Extract the non-revoked indicators

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- On a new machine, test first with `--test-limit 50` (a few seconds).
- Output: `JSON/<PREFIX>_indicators.jsonl`.
- **Check:** `Check: OK` and `Scope check: OK`, no `[WARNING]` or `[ERROR]` line.
- An unreadable indicator is skipped and the export goes on: its ThreatQ id is listed on `[ERROR] N indicators skipped, ThreatQ ids: ...` (`Check: MISMATCH`). An unreadable field is left empty (`[WARNING]`). Keep the log for analysis.

### 3. Ingest the non-revoked indicators

```bash
python3 JSONtoOCTI_Indicators.py            # dry run
python3 JSONtoOCTI_Indicators.py --import   # import
```

- Dry run: no connection to OpenCTI, the summary gives `N bundles ready (not sent)`.
- **Check:** `N bundles sent. Objects sent by type ...` (an object present in several bundles is counted in each).
- **Resume:** `python3 JSONtoOCTI_Indicators.py --import --start-line N`, N = second-to-last `Line N` displayed.
- Objects imported by an earlier version of the scripts keep their external references per source (a new import does not remove them): test on an empty instance. This applies to every ingestion step.

### 4. Extract the other objects

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Objects.py
```

- `--dry-run`: plan only. `--test-limit N`: test. `--only <code> ...`: rerun some types (e.g. `--only adversary`).
- Output in `JSON/`, one file per type with objects: `<PREFIX>_organizations`, `_intrusion_sets`, `_attack_patterns`, `_malwares`, `_yara`, `_incidents`, `_vulnerabilities`, `_reports`, `_files` (step 9), all `.jsonl`.
- **Vulnerabilities:** by default all of them, with all their sources. To keep one source: `SOURCE_FILTER = {"vulnerability": ["<source name>"]}` in `config.py` (the output shows `Source filter vulnerability: ...`; a name missing from the ThreatQ `sources` table stops the script). To skip them: add `"vulnerability"` to `EXCLUDE` in `TQtoJSON_Objects.py`.
- **Check:** `OK` for every type in `Global summary`, no `[WARNING]` or `[ERROR]` line. Read errors: as in step 2.

### 5. Ingest the other objects

Prerequisites: step 3 completed and the MITRE ATT&CK connector run.

```bash
python3 JSONtoOCTI_Objects.py            # dry run and attack pattern check
python3 JSONtoOCTI_Objects.py --import   # import
```

Types sent in this order: organizations, intrusion_sets, attack_patterns, malwares, yara, incidents, vulnerabilities, reports. A missing file is skipped with a `[WARNING]`, except for a type listed in `--only`, which stops the script.

**5a. Dry run and attack pattern check (before the first import)**

Nothing is sent, but the script reads OpenCTI to look up each ThreatQ attack pattern by its MITRE ID: `OPENCTI_URL` and `OPENCTI_TOKEN` are needed (or `--no-ap-check`). The first line gives the number of attack patterns in OpenCTI: it must not be 0. Results in the log and in a CSV (see [Attack pattern report](#attack-pattern-report-step-5)).

| Status | Meaning | What to do |
|---|---|---|
| `OK` | Linked to the MITRE attack pattern (deprecated techniques included) | Nothing |
| `RENAMED` | Linked, but the ThreatQ name differs | Nothing |
| `NOT_FOUND` | No attack pattern with this ID (revoked or PRE-ATT&CK technique, typo): the import creates one without description | Review with the analysts |
| `REVOKED` | Revoked in OpenCTI: the reports will point to it | Same |
| `OTHER_AUTHOR` | Not created by `MITRE_AUTHOR` (other connector or previous import) | `0` expected on a new instance |
| `NO_MITRE_ID` | No MITRE ID in the name (e.g. a tactic `TA0002 - Execution`): created with the ThreatQ name | Review with the analysts |

- Run it **before the first import**: afterwards, the imported attack patterns show as `OTHER_AUTHOR`.
- In `JSONtoOCTI_Objects.py`: `MITRE_AUTHOR = ""` disables the author check, `AP_LOG_TOP` sets how many attack patterns are logged per status.
- Also check the summary lines `vulnerabilities with TLP <TLP>: N`.

**5b. Import:** `python3 JSONtoOCTI_Objects.py --import`. The check runs again before anything is sent.

- At this step, the reports only link the non-revoked indicators (see step 8). Note the line `N indicators linked to the reports, M found`.
- The summary gives, per type, the number of objects with `Source:` labels (e.g. `vulnerability with "Source:" labels: N`).
- **Resume:** `--import --only <type in progress> <following types> --start-line N`, N = second-to-last `Line N` displayed (applies to the first type listed). Example: `--import --only vulnerabilities reports --start-line 12000`.

### 6. Extract the expired indicators

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py --expired
```

Output: `JSON/<PREFIX>_indicators_expired.jsonl`. Check as in step 2.

### 7. Ingest the expired indicators

```bash
python3 JSONtoOCTI_Indicators.py --import --expired
```

The indicators are imported as revoked. Dry run: without `--import`. Resume: `--start-line N`, as in step 3.

### 8. Update the reports

Links the reports to the expired indicators. Prerequisite: step 7 completed.

```bash
python3 JSONtoOCTI_Objects.py --import --only reports --with-expired
```

**No indicator is sent at this step.** The script reads both indicator files only to compute the STIX IDs of the indicators linked to each report, then sends the reports alone, each with its full list of linked objects, so that no existing link is lost. The existing reports are updated, not duplicated.

- **Check in the log:** in `N indicators linked to the reports, M found`, M is higher than at step 5. `links report -> indicator missing from INDICATOR_FILES` is much lower (a remainder is normal: indicator types not handled by the ingestion).
- **Check in OpenCTI:** a report linked to an expired indicator shows the revoked indicator.

### 9. Ingest the attachments

Independent of the other ingestion steps. Prerequisite: a copy of the ThreatQ attachment storage folder on the ingestion machine, with its sub-folders (e.g. `5/c/62c3ce0f08db7de4f2441cc67b68b1`). To locate it on the ThreatQ server:

```bash
sudo find / -path "*5/c/62c3ce0f08db7de4f2441cc67b68b1*" 2>/dev/null
```

The storage folder is everything before `5/c/...`.

- `FILES_DIR` in `config.py`: full path of the copy (`~` not accepted), prefixed to the `path` of each file.
- Optional, in `JSONtoOCTI_Files.py`: `REPORT_NAME_FIELD` (`"title"`), `TLP_OVERRIDE` (e.g. `{2: "AMBER"}`), `NO_TRIGGER_IMPORT` (`True`).

```bash
python3 JSONtoOCTI_Files.py            # dry run: files checked
python3 JSONtoOCTI_Files.py --import   # import
```

- **Dry run check:** `N files checked and ready (not sent)` (N = lines of `<PREFIX>_files.jsonl`), `0 files not found on disk` and `0 files rejected by the integrity check`.
- **Import check:** `N files attached to their report`; in OpenCTI, the report holds the file under its original name.
- **Resume:** `--import --start-line N`, N = last `Line N` displayed.

## The OUTPUTS folder: logs and report

### Logs

Every run writes its full terminal output to a new file, `OUTPUTS/<script name>_<YYYYMMDD_HHMMSS>.log` (path shown on the first line), line by line: if the script stops before the end, the log holds everything until then. `LOG_TO_FILE = False` disables it.

- Line format: `14:02:31  [INFO] Line 120000 / 2400000 (850 lines/s, ~45 min left)`. Labels: `[INFO]`, `[WARNING]` (to review, the run goes on), `[ERROR]` (a line or object skipped), `[STOP]` (the script stops). To list what needs a look: `grep -E "WARNING|ERROR|STOP" OUTPUTS/<log file>`.
- `JSONtoOCTI_Indicators.py` logs the first 5 repeated messages of each kind (`REPEAT_EXAMPLES`), the totals are under `Repeated messages`.
- Keep the logs of the production runs: they are the trace of the migration.

### Attack pattern report (step 5)

`OUTPUTS/<PREFIX>_attack_patterns_octi_check_<YYYYMMDD_HHMMSS>.csv`, same timestamp as the log of the run. `;` delimiter, UTF-8 with BOM: it opens directly in Excel or Numbers. One row per ThreatQ attack pattern, the non-linked ones first, sorted by `events_linked`.

| Column | Content |
|---|---|
| `status` | See [step 5](#5-ingest-the-other-objects) |
| `tq_id`, `tq_name` | ThreatQ id and name |
| `mitre_id` | MITRE ID read from the name (`T1059.001 - PowerShell` gives `T1059.001`) |
| `stix_id` | STIX ID sent by the import |
| `octi_name`, `octi_author` | Name and author found in OpenCTI (empty if not found) |
| `octi_same_name` | MITRE IDs of the active OpenCTI attack patterns with the same name (often the replacement of a revoked technique) |
| `events_linked` | ThreatQ events (future reports) linked: the impact of a non-linked case |

**Analysis:** keep the rows `NOT_FOUND`, `REVOKED`, `OTHER_AUTHOR` and `NO_MITRE_ID` (the first ones carry most of the impact) and decide with the analysts: accept as is, or note the replacement technique (`octi_same_name` is a lead, to confirm on the MITRE ATT&CK site). The scripts do not remap anything. Keep the CSV as a record.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `[STOP] config.py not found` | Run the script from the project folder, next to `config.py` |
| `error: unrecognized arguments: ...` | Option unknown to this script: check `--help` |
| `UnicodeDecodeError` during the extraction | The object is skipped and listed on the `[ERROR] ... skipped, ThreatQ ids: ...` line: send the full output for analysis |
| `[STOP] Missing columns: ...` | The ThreatQ schema differs from the expected one: the queries must be adapted |
| `Check: MISMATCH` | Objects skipped (see `[ERROR] ... skipped`) or database modified during the export |
| `[STOP] SOURCE_FILTER in config.py must be a dictionary` | One key per type, e.g. `{"indicator": ["<source name>"]}` |
| `SSLError`, `CERTIFICATE_VERIFY_FAILED` | Self-signed or internal certificate: `OPENCTI_SSL_VERIFY = False` in `config.py` |
| `[WARNING] Sending failed (attempt x/8) ...` | OpenCTI overloaded (504) or network drop: the script retries. After 8 attempts, resume with `--start-line` |
| `[STOP] OpenCTI connection failed, needed by the attack pattern check` | Fill `OPENCTI_URL` and `OPENCTI_TOKEN`, or run with `--no-ap-check` |
| `[STOP] FILES_DIR not found: ...` | Set `FILES_DIR` in `config.py` (see step 9) |
| `No module named pip` | Install the `python3-pip` system package |
