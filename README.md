# TQtoOCTI: ThreatQ to OpenCTI migration

Python scripts to migrate a **ThreatQuotient (ThreatQ)** database to **OpenCTI**, in two independent stages:

1. **Extraction** (`TQtoJSON_*.py`): read-only queries on the ThreatQ MariaDB database, written to JSON Lines files.
2. **Ingestion** (`JSONtoOCTI_*.py`): the JSON Lines files are converted to STIX 2.1 and sent to OpenCTI through its HTTPS API (pycti). RabbitMQ is never used.

STIX IDs are deterministic: running a step again updates the objects already imported, it never creates duplicates.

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
- [Reusing the scripts for another migration](#reusing-the-scripts-for-another-migration)

## What is migrated

| ThreatQ | OpenCTI | Scripts |
|---|---|---|
| Indicators (not Expired) | Indicator + Observable (`based-on`), `indicates` to Malware / Intrusion Set, IP `located-at` Country | `TQtoJSON_Indicators.py`, `JSONtoOCTI_Indicators.py` |
| Indicators with status Expired | Revoked indicators | same scripts, `EXPORT_EXPIRED = True` |
| Identities | Organizations | `TQtoJSON_Objects.py`, `JSONtoOCTI_Objects.py` |
| Adversaries | Intrusion Sets | same |
| Attack patterns | Linked to the existing MITRE ATT&CK attack patterns by their ID (`Txxxx`), sent as minimal objects | same |
| Malware | Malware (raw ThreatQ name), `uses` attack pattern | same |
| Signatures (YARA) | YARA indicators | same |
| Incidents | Incidents, `targets` organization, `attributed-to` intrusion set | same |
| Vulnerabilities | CVE enriched with labels, external references and TLP only (never description nor CVSS), restricted with `SOURCE_FILTER` | same |
| Events | Reports, with their linked objects (indicators, attack patterns, intrusion sets, malware, CVE) | same |
| Attachments | One report per file, the file attached under its original name | `TQtoJSON_Objects.py`, `JSONtoOCTI_Files.py` |
| Campaigns, courses of action | Not migrated | |

Main rules:

- **Author:** the first (oldest) source of each indicator (`author_name` if it has none). `author_name` for all the other objects, except the attack patterns (sent without author, they keep the MITRE one).
- **TLP:** the most restrictive TLP of the sources, unless the object has a TLP attribute, which takes precedence. For vulnerabilities, the most restrictive of both is kept. `TLP:AMBER+STRICT` is supported.
- **Labels:** the ThreatQ tags, and the attributes listed in `LABEL_ATTRIBUTES` (`prefix:value`).
- **Data as is:** ThreatQ values are migrated without cleaning nor normalization (except the renamings listed in `ADVERSARY_RENAME` and `COUNTRY_RENAME`).

## Repository layout

```
TQtoOCTI/
├── README.md                     this page (English)
├── README.fr.md                  French version
├── TQtoJSON_Indicators.py        ThreatQ indicators  -> JSON/<PREFIX>_indicators*.jsonl
├── TQtoJSON_Objects.py           other ThreatQ objects -> JSON/<PREFIX>_<type>.jsonl
├── JSONtoOCTI_Indicators.py      JSON/<PREFIX>_indicators*.jsonl -> OpenCTI
├── JSONtoOCTI_Objects.py         JSON/<PREFIX>_<type>.jsonl -> OpenCTI (+ attack pattern check)
├── JSONtoOCTI_Files.py           JSON/<PREFIX>_files.jsonl + attachment files on disk -> OpenCTI
├── JSON/                         JSON Lines files, created by the extraction (not versioned)
└── OUTPUTS/                      log of every run and CSV report, created by the scripts (not versioned)
```

`<PREFIX>` is the value of `FILE_PREFIX`. All the scripts are run **from this folder**.

## Requirements

The scripts run on two kinds of machines, possibly the same one.

**Extraction machine** (`TQtoJSON_*.py`): a machine that can reach the ThreatQ MariaDB database (it can be the ThreatQ host). Without access to it, the extraction can run on a local copy: see [Optional: working without access to the ThreatQ database](#optional-working-without-access-to-the-threatq-database).

- Python 3.6 or later
- PyMySQL: `python3 -m pip install --user "PyMySQL==1.0.2"`
  - 1.0.2 is the last version supporting Python 3.6. With Python 3.7 or later, a recent version also works.
  - Without internet access: `pip3 download "PyMySQL==1.0.2" --no-deps -d wheels` on another machine, copy the `.whl` file, then `python3 -m pip install --user PyMySQL-1.0.2-py3-none-any.whl`.
  - If `python3 -m pip` answers `No module named pip`, install the `python3-pip` system package first.
- MariaDB 10.5 or later on the database server (the queries use `JSON_ARRAYAGG` with `ORDER BY`): see [step 0](#0-check-the-database-server)
- A database or server whose default character set is latin1 (MariaDB 10.5 default) is handled: the texts gathered by the queries are sent in hexadecimal and decoded by the scripts. Nothing to change.
- With Python 3.6, run the scripts with `PYTHONIOENCODING=utf-8`: otherwise an accented name in the output can stop the script when the terminal is not in UTF-8 (cron, sudo...). The JSON files are always written in UTF-8. The commands below include it.
- Several GB of free disk space for the indicators of a full production database.
- Run the extraction outside working hours or on a copy of the database: the queries read the whole database (several hours for the indicators).

**Ingestion machine** (`JSONtoOCTI_*.py`): a machine that can reach the OpenCTI instance.

- Python 3.10 or later (tested with Python 3.12): pycti 7.x does not install on older versions
- `pip install stix2 python-dateutil "pycti==<exact version of the OpenCTI instance>"`

**Both machines:** a `JSON` folder next to the scripts, created by the extraction scripts if missing. On the ingestion machine, copy the files produced by the extraction into it.

## Optional: working without access to the ThreatQ database

If no machine can reach the ThreatQ database (no network access, no database account...), the extraction can run on a copy: the ThreatQ administrator exports the whole database to an SQL file, which is loaded into a local MariaDB running in Docker. The extraction scripts then read this copy. The rest of the procedure does not change.

### Export the database (ThreatQ administrator)

On the ThreatQ server, with an account that can read the database (`mysqldump` if the `mariadb-dump` command does not exist):

```bash
mariadb-dump -u <user> -p --single-transaction <database> | gzip > threatq_dump.sql.gz
```

- `--single-transaction` exports a consistent copy without locking the InnoDB tables: ThreatQ keeps running.
- The file can be very large on a production database: check the free disk space first.
- Also ask for the name of the database, the result of `SELECT VERSION();` (see [step 0](#0-check-the-database-server)) and, if the attachments are migrated (step 9), a copy of the attachment storage folder: the files are not in the database.

### Load the copy locally: Docker, MariaDB and phpMyAdmin

Prerequisites: Docker (Docker Desktop on macOS or Windows, Docker Engine on Linux), and free disk space for the export and for the database (the database takes more space than the compressed export).

Use the MariaDB version given by `SELECT VERSION();` (e.g. `mariadb:10.5.19`, or `mariadb:10.5`): same behaviour as the source, including the default latin1 character set.

```bash
# MariaDB, reachable from this machine only
docker network create tq
docker run -d --name mariadb --network tq \
  -e MARIADB_ROOT_PASSWORD=<password> \
  -p 127.0.0.1:3306:3306 -v tq_mariadb:/var/lib/mysql \
  mariadb:10.5 --max-allowed-packet=1G
docker logs -f mariadb    # wait for the last "ready for connections" (after "MariaDB init process done"), then Ctrl+C

# Create the database and load the export (long on a full database)
docker exec -i mariadb mariadb -uroot -p<password> -e "CREATE DATABASE <database>"
gunzip -c threatq_dump.sql.gz | docker exec -i mariadb mariadb -uroot -p<password> <database>

# Optional: phpMyAdmin to browse the tables, on http://localhost:8080 (user root)
docker run -d --name phpmyadmin --network tq -e PMA_HOST=mariadb -p 127.0.0.1:8080:80 phpmyadmin
```

- Load the export on the command line, not with phpMyAdmin: its upload is limited in size and not suited to a file this large. phpMyAdmin is only useful to browse the tables and run read-only queries.
- To follow the progress of the load: `pv threatq_dump.sql.gz | gunzip | docker exec -i mariadb mariadb -uroot -p<password> <database>` (`pv` must be installed).
- The ports are bound to `127.0.0.1`: the copy holds the customer data and is not reachable from the network.
- Error `The user specified as a definer ('<user>'@'localhost') does not exist`: a view of the export references a ThreatQ user missing from the local server. Create it: `docker exec -i mariadb mariadb -uroot -p<password> -e "CREATE USER IF NOT EXISTS '<user>'@'localhost'"`.
- The database is kept in the `tq_mariadb` volume: `docker stop mariadb` and `docker start mariadb` do not require loading it again.

### Use the copy

- Step 0: run the checks in the container: `docker exec -it mariadb mariadb -uroot -p <database>`.
- Step 1: in the `DB` block of the `TQtoJSON_*.py` scripts: `host` = `127.0.0.1`, `port` = `3306`, `user` = `root`, `password` and `database` as above.
- Steps 2, 4 and 6 run on this machine. It can also be the ingestion machine.
- Step 9: `FILES_DIR` = full path of the copy of the attachment storage folder.
- At the end of the migration, delete the copy: `docker rm -f phpmyadmin mariadb`, `docker volume rm tq_mariadb`, `docker network rm tq`, and the export file.

## Before you start: the OpenCTI instance

| Prerequisite | Required | Why |
|---|---|---|
| **MITRE ATT&CK connector** run completely | **Yes**, before step 5 | The attack patterns are sent as minimal objects (name + MITRE ID). They merge with the MITRE techniques already in OpenCTI, which keep their description and author. Without them, the import creates attack patterns with no description, and the attack pattern check reports every one as `NOT_FOUND` |
| **CVE connector** (NVD) run | Recommended, before step 5, when vulnerabilities are migrated | The CVEs only carry labels, external references and TLP. They merge by name with the CVE already present. Without it, the CVEs are created with this content only, until the CVE connector completes them |
| A dedicated user and its API token | Yes | Technical user for the ingestion (Connectors group, Connector role) |
| A `connector_id` | Yes | A unique UUID: `python3 -c "import uuid; print(uuid.uuid4())"`, the same in the three `JSONtoOCTI_*.py` scripts |

The attack pattern check of step 5 confirms the first prerequisite: its first line gives the number of attack patterns found in OpenCTI, which must not be 0.

> Not verified: how OpenCTI merges an existing CVE with the CVE sent by the scripts (marking, author, confidence). Check it on a test instance before the production import.

## Configuration

Each script is configured by the variables at its top. The main ones:

| Variable | Scripts | Meaning |
|---|---|---|
| `FILE_PREFIX` | all | Prefix of the JSON Lines and CSV files: `<PREFIX>_<type>.jsonl`. **Same value in all the scripts** |
| `JSON_DIR` | all | Folder of the JSON Lines files (`JSON`) |
| `DB` | `TQtoJSON_*.py` | Database access: `host`, `port`, `user`, `password`, `database` |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Only the objects having one of these ThreatQ sources are exported, with the content of these sources only. `{}` / `[]` = no filter |
| `EXCLUDE`, `ONLY` | `TQtoJSON_Objects.py` | Object types ignored / exported alone (`object_definitions` codes) |
| `url`, `token`, `connector_id` | `JSONtoOCTI_*.py` | OpenCTI connection |
| `author_name` | `JSONtoOCTI_*.py` | Organization name, **same value in the three scripts**: author of the objects (indicators: only those without ThreatQ source) and name of the connector in OpenCTI (`<author_name> ThreatQ Import`) |
| `DRY_RUN` | `TQtoJSON_Objects.py`, `JSONtoOCTI_*.py` | `True`: everything is checked and built, nothing is sent to OpenCTI nor exported (the CSV report of step 5 is still written). The `JSONtoOCTI_*.py` scripts are delivered with `DRY_RUN = True`: set `False` for the real import |
| `TEST_LIMIT` | most scripts | `0` = everything, `N` = first N lines or objects (test) |
| `START_LINE` | `JSONtoOCTI_*.py` | Resume after a crash (see each step) |
| `BATCH_SIZE` | `JSONtoOCTI_Indicators.py`, `JSONtoOCTI_Objects.py` | Distinct STIX objects per bundle sent (`1000`): an object repeated in a batch, such as the author, counts once. Lower it (e.g. `750`) if `504` errors come back often |
| `AP_CHECK`, `MITRE_AUTHOR`, `AP_LOG_TOP` | `JSONtoOCTI_Objects.py` | Attack pattern check (see [step 5](#5-ingest-the-other-objects)) |
| `OUTPUT_DIR`, `LOG_TO_FILE` | all | Folder of the logs and of the CSV report (`OUTPUTS`), created if missing. `LOG_TO_FILE = False`: no log file |
| `PYCTI_LOG_LEVEL` | `JSONtoOCTI_Objects.py` | pycti own log lines (`"warning"` by default, `"info"` to display them) |

> **Never commit a configured script.** In the repository, the connection (`url`, `token`, `connector_id`), the database access, `author_name`, `FILE_PREFIX` and `FILES_DIR` stay `CHANGEME`, and the customer-specific lists (`SOURCE_FILTER`, `ADVERSARY_RENAME`, `LABEL_ATTRIBUTES`...) stay generic.

## Migration steps

Overall order: non-revoked indicators, then the other objects, then the expired indicators, then the report update. The files (step 9) are independent of the other ingestion steps.

Every run writes its full terminal output to `OUTPUTS/` (see [Logs](#logs)): no need to redirect the output.

| Step | Machine | Script |
|---|---|---|
| 0. Check the database server | extraction | SQL |
| 1. Database access | extraction | configuration |
| 2. Extract the non-revoked indicators | extraction | `TQtoJSON_Indicators.py` |
| 3. Ingest the non-revoked indicators | ingestion | `JSONtoOCTI_Indicators.py` |
| 4. Extract the other objects | extraction | `TQtoJSON_Objects.py` |
| 5. Ingest the other objects | ingestion | `JSONtoOCTI_Objects.py` |
| 6. Extract the expired indicators | extraction | `TQtoJSON_Indicators.py` |
| 7. Ingest the expired indicators | ingestion | `JSONtoOCTI_Indicators.py` |
| 8. Update the reports | ingestion | `JSONtoOCTI_Objects.py` |
| 9. Ingest the attachments | ingestion | `JSONtoOCTI_Files.py` |

### 0. Check the database server

Read-only, on the extraction side. Connect to the ThreatQ database with `mariadb -u <user> -p <database>` (or `mysql ...` if the `mariadb` command does not exist). If the database runs in a container, run the command inside it (`docker exec -it <container> ...`). Then:

```sql
SELECT VERSION();
SELECT JSON_ARRAYAGG(x ORDER BY x) FROM (SELECT 2 AS x UNION ALL SELECT 1) t;
```

Expected: a version 10.5 or later (e.g. `10.5.19-MariaDB`), and `[1,2]` for the second query. An error on the second query means the queries must be adapted: do not run the extraction.

`mariadb --version` or `mysql --version` gives the version of the client, not of the server. Only `SELECT VERSION()` is valid.

### 1. Database access

Either work directly on the ThreatQ database, or load an SQL export of it into a MariaDB instance (10.5 or later): see [Optional: working without access to the ThreatQ database](#optional-working-without-access-to-the-threatq-database). Fill the `DB` block of `TQtoJSON_Indicators.py` and `TQtoJSON_Objects.py`: `user`, `password` and `database`.

### 2. Extract the non-revoked indicators

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- Recommended first run on a new machine: `TEST_LIMIT = 50` (a few seconds, validates Python, PyMySQL and the database access).
- Settings for the full export: `TEST_LIMIT = 0`, `EXPORT_EXPIRED = False`, `SOURCE_FILTER = []` (unless only some sources are migrated).
- Output: `JSON/<PREFIX>_indicators.jsonl`.
- **Check:** `Check: OK` and `Scope check: OK` at the end of the output, and no `ERRORS` or `WARNING` line.
- **Read errors:** an indicator that cannot be read does not stop the script. It is logged (`[ERROR] indicator <id>: skipped ...`), the export goes on, and the summary lists the skipped ThreatQ ids on the `ERRORS: ...` line (`Check` then shows `MISMATCH`). An unreadable field is logged on a `[WARN]` line and left empty. In both cases, keep the log file of the run for analysis.

### 3. Ingest the non-revoked indicators

```bash
python3 JSONtoOCTI_Indicators.py
```

- Settings: `path = os.path.join(JSON_DIR, FILE_PREFIX + "_indicators.jsonl")`, `START_LINE = 0`.
- **Dry run first** with `DRY_RUN = True` (the default): no connection to OpenCTI, nothing is sent. The output shows `Mode DRY_RUN (nothing sent): JSON/<PREFIX>_indicators.jsonl`, and the summary gives `N bundles ready (not sent). Objects by type ...`. Then `DRY_RUN = False` for the import.
- **Check:** the summary gives `N bundles sent. Objects sent by type ...`, then one line per type (indicators, observables, relationships, authors...). An object present in several bundles (author, intrusion set or country shared by many indicators) is counted in each.
- **Resume after a crash:** set `START_LINE` to the second-to-last `Line N` displayed, then run again.

### 4. Extract the other objects

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Objects.py
```

- Settings: `TEST_LIMIT = 0`, `DRY_RUN = False`, `ONLY = set()`. `DRY_RUN = True` only displays the plan (types, tables found, volumes).
- Output in `JSON/`, one file per type with objects:
  - `<PREFIX>_organizations.jsonl`
  - `<PREFIX>_intrusion_sets.jsonl`
  - `<PREFIX>_attack_patterns.jsonl`
  - `<PREFIX>_malwares.jsonl`
  - `<PREFIX>_yara.jsonl`
  - `<PREFIX>_incidents.jsonl`
  - `<PREFIX>_vulnerabilities.jsonl`
  - `<PREFIX>_reports.jsonl`
  - `<PREFIX>_files.jsonl` (ingested at step 9)
- **Vulnerabilities:** without a filter, every vulnerability is exported with the content of all its sources (NVD...). Restrict them with `SOURCE_FILTER = {"vulnerability": ["<source name>"]}`: only the vulnerabilities having this source are exported, with the attribute values and descriptions of this source only. The output then shows `Source filter vulnerability: <name> (id <id>)`, and the plan line ends with `| only sources: <name>`. A name missing from the ThreatQ `sources` table stops the script (`[STOP] SOURCE_FILTER ...: sources not found in the sources table`). To skip the vulnerabilities, add `"vulnerability"` to `EXCLUDE`.
- **Check:** `OK` for every type in the `Global summary` section, and no `ERRORS` or `WARNING` line.
- **Read errors:** same behaviour as step 2 (`[ERROR] <type> <id>: object skipped ...`, ThreatQ ids listed on the `ERRORS: ...` line of each type).
- **Rerun some types only:** `ONLY = {"<code>", ...}` with the `object_definitions` codes shown in the plan (e.g. `ONLY = {"adversary"}`).

### 5. Ingest the other objects

Prerequisites: step 3 completed (the reports reference the indicators already in OpenCTI) and the [MITRE ATT&CK connector](#before-you-start-the-opencti-instance) run.

```bash
python3 JSONtoOCTI_Objects.py
```

Settings: `INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl"]`, `ONLY = []`, `START_LINE = 0`, `TEST_LIMIT = 0`, `AP_CHECK = True`.

Types sent in this order: organizations, intrusion_sets, attack_patterns, malwares, yara, incidents, vulnerabilities, reports. A missing file is skipped with a warning (`[WARN] JSON/<PREFIX>_<type>.jsonl not found: <type> skipped ...`), except for a type listed in `ONLY`, which stops the script.

**5a. Dry run and attack pattern check (before the first import)**

Run first with `DRY_RUN = True`. Nothing is sent, but the script connects to OpenCTI **read-only** for the attack pattern check: `url` and `token` must be filled.

Each ThreatQ attack pattern is looked up in OpenCTI by the STIX ID the import will send (computed from its MITRE ID):

```
=== attack pattern check (read-only): N attack patterns in OpenCTI, M revoked
Attack pattern check (status, attack patterns, links to events):
  NOT_FOUND ...
Authors of the attack patterns found in OpenCTI: The MITRE Corporation N
[WARN] NOT_FOUND: ... attack patterns, ... events, not in OpenCTI, the import creates a new attack pattern. Most linked:
All attack patterns: OUTPUTS/<PREFIX>_attack_patterns_octi_check_<YYYYMMDD_HHMMSS>.csv
```

| Status | Meaning | What to do |
|---|---|---|
| `OK` | Linked to the MITRE attack pattern | Nothing |
| `RENAMED` | Linked (the ID is the same), but the ThreatQ name differs from the OpenCTI name | Nothing, the link is correct |
| `NOT_FOUND` | No attack pattern with this ID in OpenCTI (revoked or PRE-ATT&CK technique, typo...): the import creates a new attack pattern without description | Check the list with the analysts |
| `REVOKED` | Found, but revoked in OpenCTI: the reports will point to it | Same |
| `OTHER_AUTHOR` | Found, but not created by `MITRE_AUTHOR`: created by another connector or by a previous import | Expected `0` on an instance where only the MITRE connector creates attack patterns |
| `NO_MITRE_ID` | No MITRE ID in the ThreatQ name (e.g. a tactic `TA0002 - Execution`): the import creates an attack pattern with the ThreatQ name | Check the list with the analysts |

- Run this check **before the first import**: afterwards, the attack patterns created by the import exist in OpenCTI and show as `OTHER_AUTHOR`.
- The techniques deprecated by MITRE are imported by the MITRE connector: they show as `OK`.
- `MITRE_AUTHOR = ""` disables the author check (instance where several connectors create attack patterns). `AP_CHECK = False` disables the whole check.
- `AP_LOG_TOP` sets how many attack patterns are logged per status (`0` = table only). All of them are in the CSV: see [The OUTPUTS folder](#the-outputs-folder-logs-and-report).
- Also check the summary: one line `vulnerabilities with TLP <TLP>: N` per TLP, and the line `attack pattern check: ...` (or `all linked`).

**5b. Import**

Then `DRY_RUN = False`. The check runs again before anything is sent.

- At this step, the reports only reference the non-revoked indicators (the links to expired indicators are counted, not created: see step 8).
- Write down the line `N indicators linked to the reports, M found` of the log: it is compared at step 8.
- The summary gives the number of bundles and the objects sent by type (`... STIX objects sent in N bundles. Objects by type ...`), the author counted once per bundle.
- **Resume after a crash:** `ONLY = [type in progress and the following types]`, `START_LINE` = second-to-last `Line N` displayed (`START_LINE` only applies to the first type of `ONLY`), then run again.

### 6. Extract the expired indicators

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- Setting: `EXPORT_EXPIRED = True`.
- Output: `JSON/<PREFIX>_indicators_expired.jsonl`.
- **Check:** `Check: OK` and `Scope check: OK` at the end of the output, and no `ERRORS` or `WARNING` line (see step 2).

### 7. Ingest the expired indicators

```bash
python3 JSONtoOCTI_Indicators.py
```

- Settings: `path = os.path.join(JSON_DIR, FILE_PREFIX + "_indicators_expired.jsonl")`, `START_LINE = 0`, `DRY_RUN = False` (a dry run first is possible, as at step 3).
- The indicators are imported as revoked.

### 8. Update the reports

Links the reports to the expired indicators. Prerequisite: step 7 completed.

```bash
python3 JSONtoOCTI_Objects.py
```

Settings in `JSONtoOCTI_Objects.py`:

```python
INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl", FILE_PREFIX + "_indicators_expired.jsonl"]
ONLY = ["reports"]
START_LINE = 0
TEST_LIMIT = 0
DRY_RUN = False
```

The reports are sent again with all their indicators. Their IDs are deterministic: the existing reports are updated, no duplicate is created.

- **Check in the log:**
  - `N indicators linked to the reports, M found`: M higher than at step 5
  - `links report -> indicator missing from INDICATOR_FILES ...`: much lower than at step 5 (a remainder is expected: indicator types not handled by the ingestion)
- **Check in OpenCTI:** open a report linked to an expired indicator, the revoked indicator must appear in its content.
- Afterwards, restore the defaults: `ONLY = []`, `INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl"]`.

### 9. Ingest the attachments

```bash
python3 JSONtoOCTI_Files.py
```

Prerequisite: a copy of the ThreatQ attachment storage folder on the ingestion machine, keeping its sub-folders (e.g. `5/c/62c3ce0f08db7de4f2441cc67b68b1`). This step does not depend on the other ingestion steps.

To locate the storage folder on the ThreatQ server (read-only):

```bash
sudo find / -path "*5/c/62c3ce0f08db7de4f2441cc67b68b1*" 2>/dev/null
```

The storage folder is everything before `5/c/...` in the result.

Settings in `JSONtoOCTI_Files.py`:

- `FILES_DIR`: full path of the copy on the machine running the script (`~` is not accepted). It is prefixed to the relative `path` of each file: `FILES_DIR = "/var/log/threatq"` gives `/var/log/threatq/5/c/62c3ce0f08db7de4f2441cc67b68b1`. As long as it is `CHANGEME`, the script stops with `[STOP] FILES_DIR not found: CHANGEME ...`.
- `CHECK_SIZE = True`, `CHECK_HASH = True`, `START_LINE = 0`.
- Optional: `REPORT_NAME_FIELD` (`"title"` by default), `TLP_OVERRIDE` (`{}` by default, e.g. `{2: "AMBER"}`), `NO_TRIGGER_IMPORT` (`True` by default).

First run with `DRY_RUN = True` (the default, nothing is sent): checks that each file is present and intact (size and hash).

- **Check:**
  - `N files checked and ready (not sent)`, N = number of lines of `<PREFIX>_files.jsonl`
  - `0 files not found on disk` and `0 files rejected by the integrity check`

Then `DRY_RUN = False` for the real import: one report per file, the file attached under its original name.

- **Check:** `N files attached to their report` in the output, then search the report title in OpenCTI: the file must be attached under its original name.
- **Resume after a crash:** `START_LINE` = last `Line N` displayed, then run again.

## The OUTPUTS folder: logs and report

`OUTPUTS/` (`OUTPUT_DIR`) is created by the scripts if missing. It holds the log of every run and the CSV report of step 5.

### Logs

Every run of every script writes its full terminal output (messages, warnings, errors, Python errors) to a new file, while still displaying it:

```
OUTPUTS/<script name>_<YYYYMMDD_HHMMSS>.log      e.g. OUTPUTS/TQtoJSON_Objects_20261124_091503.log
```

- One file per run, named after the script and its start date and time (clock of the machine): a new run never overwrites a previous log.
- The first line of the output gives the path of the file: `Log file: OUTPUTS/...`.
- The file is written line by line: after a crash, it holds everything displayed until the crash.
- `LOG_TO_FILE = False` disables it.
- Keep the logs of the production runs: they are the trace of the migration (counts, checks, ThreatQ ids of the skipped objects).

### `<PREFIX>_attack_patterns_octi_check_<YYYYMMDD_HHMMSS>.csv` (step 5)

One file per run, with the same timestamp as the log file of the run (e.g. `OUTPUTS/JSONtoOCTI_Objects_20261124_091503.log` and `OUTPUTS/<PREFIX>_attack_patterns_octi_check_20261124_091503.csv`): a new run never overwrites a previous report.

One row per ThreatQ attack pattern, compared with **the attack patterns of the OpenCTI instance**. The file uses the `;` delimiter and UTF-8 with BOM: it opens directly in Excel or Numbers. The rows not linked come first, sorted by number of linked events.

| Column | Content |
|---|---|
| `status` | `NOT_FOUND`, `REVOKED`, `OTHER_AUTHOR`, `NO_MITRE_ID`, `RENAMED` or `OK` (see [step 5](#5-ingest-the-other-objects)) |
| `tq_id`, `tq_name` | ThreatQ id and name of the attack pattern |
| `mitre_id` | MITRE ID read from the ThreatQ name (`T1059.001 - PowerShell` gives `T1059.001`) |
| `stix_id` | STIX ID sent by the import |
| `octi_name`, `octi_author` | Name and author of the attack pattern found in OpenCTI (empty if not found) |
| `octi_same_name` | MITRE IDs of the active OpenCTI attack patterns with the same name. For a revoked technique, it is often its replacement |
| `events_linked` | Number of ThreatQ events (future reports) linked to the attack pattern: the impact of a non-linked case |

**How to analyse it:**

1. Look at the table of the log first. On a new instance where only the MITRE connector creates attack patterns, `OTHER_AUTHOR` is expected at `0` (and usually `REVOKED` too). `NOT_FOUND` and `NO_MITRE_ID` are the cases to review (revoked or PRE-ATT&CK techniques, tactics).
2. In the CSV, keep the rows with `NOT_FOUND`, `REVOKED`, `OTHER_AUTHOR` or `NO_MITRE_ID`. They come first, sorted by `events_linked`: the first rows carry most of the impact.
3. For each row, decide with the analysts: accept (the import creates the attack pattern with the ThreatQ name), or note the replacement technique (`octi_same_name` is a lead, to confirm on the MITRE ATT&CK site). The scripts do not remap: the decision is documented, not applied.
4. Keep the CSV of the run in `OUTPUTS/`: it documents what was imported as is.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `UnicodeDecodeError` during the extraction | Handled since the hexadecimal transfer of the texts. If it still happens, the object is skipped and listed on the `ERRORS: ...` line: send the full output for analysis |
| `[STOP] Missing columns: ...` | The ThreatQ schema differs from the expected one: the queries must be adapted |
| `Check: MISMATCH` | Objects skipped (see the `ERRORS` line) or database modified during the export |
| `[WARN] Sending failed (attempt x/8) ... -> retrying in N s` | OpenCTI overloaded (504) or network drop: the script retries by itself. After 8 attempts, resume with `START_LINE` |
| `[STOP] OpenCTI connection failed, needed by the attack pattern check` | `DRY_RUN = True` with `AP_CHECK = True` needs `url` and `token`. Fill them, or set `AP_CHECK = False` |
| `[STOP] FILES_DIR not found: ...` | `FILES_DIR` of `JSONtoOCTI_Files.py` not filled or wrong: full path of the copy of the attachment storage folder (see step 9) |
| `No module named pip` | Install the `python3-pip` system package |

## Reusing the scripts for another migration

The scripts are delivered generic: `CHANGEME` for the connection, the database and the prefixes, no source filter, no renaming. To adapt them to a ThreatQ database:

| Variable | Scripts | To adapt |
|---|---|---|
| `DB["database"]` | `TQtoJSON_*.py` | Name of the ThreatQ database |
| `FILE_PREFIX` | all | Prefix of the files, the same everywhere |
| `author_name` | `JSONtoOCTI_*.py` | Author of the objects and name of the connector |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Sources to keep (e.g. the source of the vulnerabilities enriched by the customer) |
| `EXCLUDE`, `FILE_NAMES` | `TQtoJSON_Objects.py` | Object types to migrate and file names |
| `LABEL_ATTRIBUTES` | `JSONtoOCTI_*.py` | ThreatQ attributes turned into labels, including the customer-specific attributes |
| `ADVERSARY_RENAME`, `COUNTRY_RENAME` | `JSONtoOCTI_*.py` | Renamings of names spelled in several ways |
| `STATUS_POLICY` | `JSONtoOCTI_Indicators.py` | Handling of each ThreatQ indicator status |
| `CONTENT_TYPES`, `TLP_OVERRIDE` | `JSONtoOCTI_Files.py` | MIME types and manual TLP of the attachments |

Run every step on a test instance first, with `TEST_LIMIT` and `DRY_RUN`, before the production import.
