# TQtoOCTI : migration ThreatQ vers OpenCTI

Scripts Python pour migrer une base **ThreatQuotient (ThreatQ)** vers **OpenCTI**, en deux étapes :

1. **Extraction** (`TQtoJSON_*.py`) : requêtes en lecture seule sur la base MariaDB de ThreatQ, écrites dans des fichiers JSON Lines.
2. **Ingestion** (`JSONtoOCTI_*.py`) : les fichiers JSON Lines sont convertis en STIX 2.1 et envoyés à OpenCTI par son API HTTPS (pycti, sans RabbitMQ).

Les ID STIX sont déterministes : relancer une étape met à jour les objets, sans jamais créer de doublon.

Les scripts affichent leurs messages en anglais : ils sont cités ici en anglais, mot pour mot.

English version: [README.md](README.md)

## Sommaire

- [Ce qui est migré](#ce-qui-est-migré)
- [Organisation du dépôt](#organisation-du-dépôt)
- [Pré-requis](#pré-requis)
- [Facultatif : travailler sans accès à la base ThreatQ](#facultatif--travailler-sans-accès-à-la-base-threatq)
- [Avant de commencer : l'instance OpenCTI](#avant-de-commencer--linstance-opencti)
- [Configuration](#configuration)
- [Étapes de la migration](#étapes-de-la-migration)
- [Le dossier OUTPUTS : logs et rapport](#le-dossier-outputs--logs-et-rapport)
- [Dépannage](#dépannage)

## Ce qui est migré

| ThreatQ | OpenCTI | Scripts |
|---|---|---|
| Indicateurs (hors Expired) | Indicateur + observable (`based-on`), `indicates` vers malware / intrusion set, IP `located-at` pays | `TQtoJSON_Indicators.py`, `JSONtoOCTI_Indicators.py` |
| Indicateurs au statut Expired | Indicateurs révoqués | mêmes scripts, `--expired` |
| Identities | Organizations | `TQtoJSON_Objects.py`, `JSONtoOCTI_Objects.py` |
| Adversaries | Intrusion Sets | idem |
| Attack patterns | Rattachés aux attack patterns MITRE ATT&CK existants par leur ID (`Txxxx`) | idem |
| Malware | Malware (nom ThreatQ brut), `uses` vers l'attack pattern | idem |
| Signatures (YARA) | Indicateurs YARA | idem |
| Incidents | Incidents, `targets` vers l'organisation, `attributed-to` vers l'intrusion set | idem |
| Vulnérabilités | CVE avec labels, références externes URL et TLP uniquement (jamais de description ni de CVSS) | idem |
| Events | Reports, avec leurs objets liés | idem |
| Pièces jointes | Un report par fichier, le fichier attaché sous son nom d'origine | `TQtoJSON_Objects.py`, `JSONtoOCTI_Files.py` |
| Campaigns, courses of action | Non migrés | |

Règles principales :

- **Auteur :** la première source (la plus ancienne) de chaque indicateur, sinon `AUTHOR_NAME`. `AUTHOR_NAME` pour tous les autres objets, sauf les attack patterns (ils gardent l'auteur MITRE).
- **Sources :** un label `Source: <nom>` par source ThreatQ. Indicateurs : les sources après la première (la première est l'auteur), sur l'indicateur et son observable. Autres objets et pièces jointes : toutes leurs sources, sauf une source nommée `AUTHOR_NAME` (déjà l'auteur). Pas de référence externe par source : une référence partagée par de nombreux objets ralentit l'ingestion. Tous les objets gardent leurs références externes URL (attribut `Reference`).
- **TLP :** le TLP le plus restrictif des sources, sauf si l'objet a un attribut TLP (vulnérabilités : le plus restrictif des deux). `TLP:AMBER+STRICT` est géré.
- **Labels :** les tags ThreatQ, les attributs listés dans `LABEL_ATTRIBUTES` (`préfixe:valeur`) et les sources (`Source: <nom>`).
- **Données telles quelles :** ni nettoyage ni normalisation, hors `ADVERSARY_RENAME` et `COUNTRY_RENAME`.

## Organisation du dépôt

```
TQtoOCTI/
├── README.md                     page d'accueil (anglais)
├── README.fr.md                  cette page (français)
├── .gitignore                    fichiers jamais publiés : JSON/, OUTPUTS/, exports SQL, cache Python
├── config.py                     configuration, livrée avec des CHANGEME (voir Configuration)
├── TQtoJSON_Indicators.py        indicateurs ThreatQ -> JSON/<PREFIX>_indicators*.jsonl
├── TQtoJSON_Objects.py           autres objets ThreatQ -> JSON/<PREFIX>_<type>.jsonl
├── JSONtoOCTI_Indicators.py      JSON/<PREFIX>_indicators*.jsonl -> OpenCTI
├── JSONtoOCTI_Objects.py         JSON/<PREFIX>_<type>.jsonl -> OpenCTI (+ contrôle des attack patterns)
├── JSONtoOCTI_Files.py           JSON/<PREFIX>_files.jsonl + fichiers des pièces jointes sur disque -> OpenCTI
├── JSON/                         fichiers JSON Lines, créé par l'extraction (non versionné)
└── OUTPUTS/                      logs et rapport CSV, créé par les scripts (non versionné)
```

`<PREFIX>` est la valeur de `FILE_PREFIX`. Tous les scripts se lancent **depuis ce dossier**.

## Pré-requis

**Machine d'extraction** (`TQtoJSON_*.py`) : accède à la base ThreatQ, ou à une copie de celle-ci (voir [Facultatif : travailler sans accès à la base ThreatQ](#facultatif--travailler-sans-accès-à-la-base-threatq)).

- Python 3.6 ou plus récent, et PyMySQL : `python3 -m pip install --user "PyMySQL==1.0.2"` (dernière version compatible avec Python 3.6 ; à partir de Python 3.7, une version récente convient).
  - Sans accès internet : `pip3 download "PyMySQL==1.0.2" --no-deps -d wheels` sur une autre machine, copier le `.whl`, puis `python3 -m pip install --user PyMySQL-1.0.2-py3-none-any.whl`.
  - `No module named pip` : installer le paquet système `python3-pip`.
- MariaDB 10.5 ou plus récent sur le serveur de base de données : voir l'[étape 0](#0-vérifier-le-serveur-de-base-de-données). Un jeu de caractères latin1 par défaut est géré.
- Avec Python 3.6, garder `PYTHONIOENCODING=utf-8` devant les commandes (déjà inclus ci-dessous) : sinon un nom accentué peut arrêter le script dans un terminal qui n'est pas en UTF-8.
- Plusieurs Go d'espace disque libre. Lancer l'extraction en dehors des heures de travail ou sur une copie : elle lit toute la base (plusieurs heures pour les indicateurs).

**Machine d'ingestion** (`JSONtoOCTI_*.py`) : accède à l'instance OpenCTI.

- Python 3.10 ou plus récent (testé avec 3.12)
- `pip install stix2 python-dateutil "pycti==<version exacte de l'instance OpenCTI>"`

**Les deux machines :** un `config.py` rempli à côté des scripts (voir [Configuration](#configuration)). Copier les fichiers de `JSON/` produits par l'extraction sur la machine d'ingestion. `python3 <script>.py --help` répond sans `config.py`, PyMySQL ni pycti : pratique pour vérifier une nouvelle machine.

## Facultatif : travailler sans accès à la base ThreatQ

L'administrateur ThreatQ exporte la base dans un fichier SQL, chargé ensuite dans n'importe quel serveur MariaDB (10.5 ou plus) accessible depuis la machine d'extraction : installation locale, machine virtuelle, serveur de base de données existant... Les scripts d'extraction lisent alors cette copie, le reste ne change pas. Docker est utilisé ci-dessous à titre d'exemple, comme une solution simple parmi d'autres.

**Export** (sur le serveur ThreatQ ; `mysqldump` si `mariadb-dump` n'existe pas) :

```bash
mariadb-dump -u <utilisateur> -p --single-transaction <base> | gzip > threatq_dump.sql.gz
```

`--single-transaction` ne verrouille pas les tables : ThreatQ continue de tourner. Demander aussi le nom de la base, le résultat de `SELECT VERSION();` et, si les pièces jointes sont migrées (étape 9), une copie du dossier de stockage des pièces jointes.

**Chargement :** utiliser la version de MariaDB donnée par `SELECT VERSION();` (même comportement que la source). Sur un serveur MariaDB existant, créer la base, puis charger l'export avec `gunzip -c threatq_dump.sql.gz | mariadb -u <utilisateur> -p <base>`.

**Exemple avec Docker** (par exemple `mariadb:10.5`) :

```bash
# MariaDB, accessible depuis cette machine uniquement
docker network create tq
docker run -d --name mariadb --network tq \
  -e MARIADB_ROOT_PASSWORD=<mot de passe> \
  -p 127.0.0.1:3306:3306 -v tq_mariadb:/var/lib/mysql \
  mariadb:10.5 --max-allowed-packet=1G
docker logs -f mariadb    # attendre le dernier "ready for connections", puis Ctrl+C

# Créer la base et charger l'export (long sur une base complète)
docker exec -i mariadb mariadb -uroot -p<mot de passe> -e "CREATE DATABASE <base>"
gunzip -c threatq_dump.sql.gz | docker exec -i mariadb mariadb -uroot -p<mot de passe> <base>

# Facultatif : phpMyAdmin pour parcourir les tables, sur http://localhost:8080 (utilisateur root)
docker run -d --name phpmyadmin --network tq -e PMA_HOST=mariadb -p 127.0.0.1:8080:80 phpmyadmin
```

- Charger l'export en ligne de commande, pas avec phpMyAdmin (taille limitée). Pour suivre la progression : `pv threatq_dump.sql.gz | gunzip | docker exec -i mariadb mariadb -uroot -p<mot de passe> <base>`.
- Quel que soit le serveur, la copie ne doit pas être accessible depuis le réseau : elle contient les données du client (dans l'exemple, les ports sont limités à `127.0.0.1`).
- Erreur `The user specified as a definer ('<utilisateur>'@'localhost') does not exist` : créer cet utilisateur sur le serveur, `CREATE USER IF NOT EXISTS '<utilisateur>'@'localhost'` (avec Docker : `docker exec -i mariadb mariadb -uroot -p<mot de passe> -e "..."`).
- Les données restent dans le volume `tq_mariadb` après `docker stop` / `docker start`.

**Utilisation :** dans `config.py`, `DB` = les paramètres de connexion de la copie (exemple Docker : `127.0.0.1`, port `3306`, utilisateur `root`). Étape 0 : lancer les contrôles sur la copie (exemple Docker : `docker exec -it mariadb mariadb -uroot -p <base>`). Étape 9 : `FILES_DIR` = copie du dossier de stockage. À la fin de la migration, supprimer la copie et le fichier d'export (exemple Docker : `docker rm -f phpmyadmin mariadb`, `docker volume rm tq_mariadb`, `docker network rm tq`).

## Avant de commencer : l'instance OpenCTI

| Pré-requis | Obligatoire | Pourquoi |
|---|---|---|
| **Connecteur MITRE ATT&CK**, exécuté entièrement | **Oui**, avant l'étape 5 | Les attack patterns sont envoyés comme objets minimaux et fusionnent avec les techniques MITRE, qui gardent leur description et leur auteur. Sans elles, l'import crée des attack patterns sans description, et le contrôle les signale tous en `NOT_FOUND` |
| **Connecteur CVE** (NVD) | Conseillé avant l'étape 5, si les vulnérabilités sont migrées | Les CVE ne portent que labels, références et TLP, et fusionnent par leur nom avec la CVE existante |
| Utilisateur dédié et token d'API | Oui | Groupe Connectors, rôle Connector |
| `CONNECTOR_ID` | Oui | UUID unique : `python3 -c "import uuid; print(uuid.uuid4())"`, renseigné une fois dans `config.py` |

> Non vérifié : la façon dont OpenCTI fusionne une CVE existante avec la CVE envoyée par les scripts (marquage, auteur, niveau de confiance). À tester d'abord sur une instance de test.

## Configuration

Tous les réglages sont dans `config.py`, lu par les cinq scripts. Les options de lancement se passent en ligne de commande : rien à modifier dans les scripts entre deux lancements.

### Le fichier config.py (une seule fois)

Remplacer chaque `CHANGEME` :

| Variable | Utilisée par | Rôle |
|---|---|---|
| `DB` | `TQtoJSON_*.py` | Accès à la base : `host`, `port`, `user`, `password`, `database` |
| `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` | `JSONtoOCTI_*.py` | Connexion à OpenCTI |
| `OPENCTI_SSL_VERIFY` | `JSONtoOCTI_*.py` | `True` (valeur livrée). `False` pour un certificat auto-signé ou interne (une ligne `[WARNING]` à la connexion) |
| `AUTHOR_NAME` | `JSONtoOCTI_*.py` | Auteur des objets et nom du connecteur (`<AUTHOR_NAME> ThreatQ Import`) |
| `FILE_PREFIX` | tous | Préfixe des fichiers : `<PREFIX>_<type>.jsonl` |
| `JSON_DIR`, `OUTPUT_DIR` | tous | Dossiers `JSON` et `OUTPUTS`, créés s'ils n'existent pas |
| `LOG_TO_FILE` | tous | `False` : pas de fichier de log |
| `FILES_DIR` | `JSONtoOCTI_Files.py` | Chemin complet de la copie du stockage des pièces jointes (voir l'[étape 9](#9-ingérer-les-pièces-jointes)) |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Par type : seulement les objets de ces sources, avec leur seul contenu, par exemple `{"vulnerability": ["<nom de la source>"]}`. Clé `"indicator"` : `TQtoJSON_Indicators.py`. `{}` (valeur livrée) : pas de filtre |
| `ADVERSARY_RENAME`, `COUNTRY_RENAME` | `JSONtoOCTI_*.py` | Noms écrits de plusieurs façons : `{"nom ThreatQ": "nom conservé"}` |
| `DRY_RUN` | `JSONtoOCTI_*.py` | Mode des lancements, normalement défini ici : `True` (valeur livrée) essai à blanc, `False` import réel. `--import` / `--dry-run` le remplacent le temps d'un lancement |
| `BATCH_SIZE` | `JSONtoOCTI_Indicators.py`, `JSONtoOCTI_Objects.py` | Objets STIX distincts par bundle (`1000`). Le baisser (par exemple à `750`) si les erreurs `504` se répètent |
| `CHECK_SIZE`, `CHECK_HASH` | `JSONtoOCTI_Files.py` | Contrôles de taille et de hash des pièces jointes (`True`) |

Sans `config.py` dans son dossier, un script s'arrête avec `[STOP] config.py not found ...`.

> **Ne jamais publier un `config.py` rempli** : il contient le mot de passe de la base et le token OpenCTI. Il fait partie du dépôt, le `.gitignore` ne le protège donc pas : vérifier ce qui part dans un commit ou un dépôt de fichiers. Avec Git, `git update-index --skip-worktree config.py` fait ignorer vos modifications locales. Les scripts ne créent pas de dossier `__pycache__/` : aucune copie compilée de `config.py` ne reste sur le disque.

### Les options de lancement

`python3 <script>.py --help` liste les options de chaque script.

| Script | Option | Rôle |
|---|---|---|
| `TQtoJSON_Indicators.py` | `--expired` | Indicateurs Expired uniquement, vers `<PREFIX>_indicators_expired.jsonl` |
| | `--test-limit N` | Les N premiers indicateurs seulement (test) |
| `TQtoJSON_Objects.py` | `--dry-run` | Plan seul (types, tables trouvées, volumes), rien n'est exporté |
| | `--test-limit N` | Les N premiers objets de chaque type seulement (test) |
| | `--only CODE ...` | Ces types seulement (codes `object_definitions` affichés dans le plan) |
| `JSONtoOCTI_Indicators.py` | `--dry-run` / `--import` | Remplace `DRY_RUN` de `config.py` pour ce lancement |
| | `--expired` | Lit `<PREFIX>_indicators_expired.jsonl` (importés comme révoqués) |
| | `--start-line N` | Reprise d'un lancement arrêté avant la fin (voir l'étape 3) |
| | `--batch-size N` | Objets par bundle (par défaut : `BATCH_SIZE`) |
| `JSONtoOCTI_Objects.py` | `--dry-run` / `--import` | Remplace `DRY_RUN` de `config.py` pour ce lancement |
| | `--only TYPE ...` | Ces types seulement : `organizations intrusion_sets attack_patterns malwares yara incidents vulnerabilities reports` |
| | `--start-line N` | Reprise, s'applique au premier type traité (voir l'étape 5) |
| | `--test-limit N` | Les N premières lignes de chaque type seulement (test) |
| | `--with-expired` | Relie aussi les reports aux indicateurs expirés (étape 8) : n'envoie que les reports, jamais d'indicateur |
| | `--batch-size N` | Objets par bundle (par défaut : `BATCH_SIZE`) |
| | `--no-ap-check` | Saute le contrôle des attack patterns (voir l'étape 5) |
| `JSONtoOCTI_Files.py` | `--dry-run` / `--import` | Remplace `DRY_RUN` de `config.py` pour ce lancement |
| | `--start-line N` | Reprise d'un lancement arrêté avant la fin (voir l'étape 9) |
| | `--no-check-size`, `--no-check-hash` | Saute le contrôle de taille / de hash des fichiers |

### Les réglages qui restent dans les scripts

Logique de migration, à modifier seulement pour adapter les scripts à une autre base ThreatQ :

- `TQtoJSON_Objects.py` : `EXCLUDE` (types non exportés), `FILE_NAMES`.
- `JSONtoOCTI_*.py` : `LABEL_ATTRIBUTES`, `SOURCE_LABEL` (label des sources, `"Source: {}"`), `PROGRESS_EVERY`.
- `JSONtoOCTI_Indicators.py` : `STATUS_POLICY`, `import_tags`, réglages du score et de la confiance, `REPEAT_EXAMPLES`.
- `JSONtoOCTI_Objects.py` : `MITRE_AUTHOR`, `AP_LOG_TOP`, `PYCTI_LOG_LEVEL` (`"info"` pour afficher les lignes de log de pycti).
- `JSONtoOCTI_Files.py` : `REPORT_NAME_FIELD`, `TLP_OVERRIDE`, `CONTENT_TYPES`, `NO_TRIGGER_IMPORT`.

## Étapes de la migration

Toujours dérouler les étapes sur une instance de test d'abord, avec `--test-limit` et un essai à blanc. Chaque lancement écrit sa sortie dans `OUTPUTS/` (voir [Logs](#logs)). Les scripts `JSONtoOCTI_*.py` tournent en essai à blanc par défaut : l'import réel demande `--import`.

| Étape | Machine | Script |
|---|---|---|
| 0. Vérifier le serveur de base de données | extraction | SQL |
| 1. Accès à la base | extraction | `config.py` |
| 2. Extraire les indicateurs non révoqués | extraction | `TQtoJSON_Indicators.py` |
| 3. Ingérer les indicateurs non révoqués | ingestion | `JSONtoOCTI_Indicators.py` |
| 4. Extraire les autres objets | extraction | `TQtoJSON_Objects.py` |
| 5. Ingérer les autres objets | ingestion | `JSONtoOCTI_Objects.py` |
| 6. Extraire les indicateurs expirés | extraction | `TQtoJSON_Indicators.py` |
| 7. Ingérer les indicateurs expirés | ingestion | `JSONtoOCTI_Indicators.py` |
| 8. Mettre à jour les reports | ingestion | `JSONtoOCTI_Objects.py` |
| 9. Ingérer les pièces jointes | ingestion | `JSONtoOCTI_Files.py` |

### 0. Vérifier le serveur de base de données

En lecture seule. Se connecter avec `mariadb -u <utilisateur> -p <base>` (ou `mysql ...` ; dans un conteneur : `docker exec -it <conteneur> ...`), puis :

```sql
SELECT VERSION();
SELECT JSON_ARRAYAGG(x ORDER BY x) FROM (SELECT 2 AS x UNION ALL SELECT 1) t;
```

Résultat attendu : 10.5 ou plus (par exemple `10.5.19-MariaDB`), et `[1,2]`. Une erreur sur la seconde requête : ne pas lancer l'extraction, les requêtes doivent être adaptées. `mariadb --version` donne la version du client, pas celle du serveur.

### 1. Accès à la base

Renseigner le bloc `DB` de `config.py` avec les paramètres de connexion de la base ThreatQ ou de sa copie.

### 2. Extraire les indicateurs non révoqués

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- Sur une nouvelle machine, tester d'abord avec `--test-limit 50` (quelques secondes).
- Fichier produit : `JSON/<PREFIX>_indicators.jsonl`.
- **Contrôle :** `Check: OK` et `Scope check: OK`, aucune ligne `[WARNING]` ou `[ERROR]`.
- Un indicateur illisible est ignoré et l'export continue : son id ThreatQ est listé sur `[ERROR] N indicators skipped, ThreatQ ids: ...` (`Check: MISMATCH`). Un champ illisible est laissé vide (`[WARNING]`). Conserver le log pour analyse.

### 3. Ingérer les indicateurs non révoqués

```bash
python3 JSONtoOCTI_Indicators.py            # essai à blanc
python3 JSONtoOCTI_Indicators.py --import   # import
```

- Essai à blanc : aucune connexion à OpenCTI, le bilan donne `N bundles ready (not sent)`.
- **Contrôle :** `N bundles sent. Objects sent by type ...` (un objet présent dans plusieurs bundles est compté dans chacun).
- **Reprise :** `python3 JSONtoOCTI_Indicators.py --import --start-line N`, N = avant-dernier `Line N` affiché.
- Les objets importés par une version précédente des scripts gardent leurs références externes par source (un nouvel import ne les retire pas) : tester sur une instance vide. C'est valable pour toutes les étapes d'ingestion.

### 4. Extraire les autres objets

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Objects.py
```

- `--dry-run` : plan seul. `--test-limit N` : test. `--only <code> ...` : relancer certains types (par exemple `--only adversary`).
- Fichiers produits dans `JSON/`, un par type ayant des objets : `<PREFIX>_organizations`, `_intrusion_sets`, `_attack_patterns`, `_malwares`, `_yara`, `_incidents`, `_vulnerabilities`, `_reports`, `_files` (étape 9), tous en `.jsonl`.
- **Vulnérabilités :** par défaut toutes, avec toutes leurs sources. Pour ne garder qu'une source : `SOURCE_FILTER = {"vulnerability": ["<nom de la source>"]}` dans `config.py` (la sortie affiche `Source filter vulnerability: ...` ; un nom absent de la table `sources` de ThreatQ arrête le script). Pour ne pas les exporter : ajouter `"vulnerability"` à `EXCLUDE` dans `TQtoJSON_Objects.py`.
- **Contrôle :** `OK` pour chaque type dans `Global summary`, aucune ligne `[WARNING]` ou `[ERROR]`. Erreurs de lecture : comme à l'étape 2.

### 5. Ingérer les autres objets

Pré-requis : étape 3 terminée et connecteur MITRE ATT&CK exécuté.

```bash
python3 JSONtoOCTI_Objects.py            # essai à blanc et contrôle des attack patterns
python3 JSONtoOCTI_Objects.py --import   # import
```

Types envoyés dans cet ordre : organizations, intrusion_sets, attack_patterns, malwares, yara, incidents, vulnerabilities, reports. Un fichier absent est ignoré avec un `[WARNING]`, sauf pour un type listé dans `--only`, qui arrête le script.

**5a. Essai à blanc et contrôle des attack patterns (avant le premier import)**

Rien n'est envoyé, mais le script lit OpenCTI pour y chercher chaque attack pattern ThreatQ par son ID MITRE : `OPENCTI_URL` et `OPENCTI_TOKEN` sont nécessaires (ou `--no-ap-check`). La première ligne donne le nombre d'attack patterns dans OpenCTI : il ne doit pas être 0. Résultats dans le log et dans un CSV (voir [Rapport des attack patterns](#rapport-des-attack-patterns-étape-5)).

| Statut | Signification | Que faire |
|---|---|---|
| `OK` | Rattaché à l'attack pattern MITRE (techniques dépréciées comprises) | Rien |
| `RENAMED` | Rattaché, mais le nom ThreatQ diffère | Rien |
| `NOT_FOUND` | Aucun attack pattern avec cet ID (technique révoquée ou PRE-ATT&CK, faute de frappe) : l'import en crée un sans description | Revoir avec les analystes |
| `REVOKED` | Révoqué dans OpenCTI : les reports pointeront vers lui | Idem |
| `OTHER_AUTHOR` | Pas créé par `MITRE_AUTHOR` (autre connecteur ou import précédent) | `0` attendu sur une nouvelle instance |
| `NO_MITRE_ID` | Pas d'ID MITRE dans le nom (par exemple une tactique `TA0002 - Execution`) : créé avec le nom ThreatQ | Revoir avec les analystes |

- Lancer ce contrôle **avant le premier import** : ensuite, les attack patterns importés ressortent en `OTHER_AUTHOR`.
- Dans `JSONtoOCTI_Objects.py` : `MITRE_AUTHOR = ""` désactive le contrôle de l'auteur, `AP_LOG_TOP` fixe le nombre d'attack patterns affichés par statut.
- Contrôler aussi les lignes `vulnerabilities with TLP <TLP>: N` du bilan.

**5b. Import :** `python3 JSONtoOCTI_Objects.py --import`. Le contrôle est refait avant tout envoi.

- À cette étape, les reports ne sont reliés qu'aux indicateurs non révoqués (voir l'étape 8). Noter la ligne `N indicators linked to the reports, M found`.
- Le bilan donne, par type, le nombre d'objets avec des labels `Source:` (par exemple `vulnerability with "Source:" labels: N`).
- **Reprise :** `--import --only <type en cours> <types suivants> --start-line N`, N = avant-dernier `Line N` affiché (s'applique au premier type listé). Exemple : `--import --only vulnerabilities reports --start-line 12000`.

### 6. Extraire les indicateurs expirés

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py --expired
```

Fichier produit : `JSON/<PREFIX>_indicators_expired.jsonl`. Contrôle comme à l'étape 2.

### 7. Ingérer les indicateurs expirés

```bash
python3 JSONtoOCTI_Indicators.py --import --expired
```

Les indicateurs sont importés comme révoqués. Essai à blanc : sans `--import`. Reprise : `--start-line N`, comme à l'étape 3.

### 8. Mettre à jour les reports

Relie les reports aux indicateurs expirés. Pré-requis : étape 7 terminée.

```bash
python3 JSONtoOCTI_Objects.py --import --only reports --with-expired
```

**Aucun indicateur n'est envoyé à cette étape.** Le script lit les deux fichiers d'indicateurs uniquement pour calculer les ID STIX des indicateurs liés à chaque report, puis envoie les seuls reports, chacun avec la liste complète de ses objets liés : aucun lien existant n'est perdu. Les reports existants sont mis à jour, sans doublon.

- **Contrôle dans le log :** dans `N indicators linked to the reports, M found`, M est plus élevé qu'à l'étape 5. `links report -> indicator missing from INDICATOR_FILES` est nettement plus bas (un reste est normal : types d'indicateurs non gérés par l'ingestion).
- **Contrôle dans OpenCTI :** un report lié à un indicateur expiré affiche l'indicateur révoqué.

### 9. Ingérer les pièces jointes

Indépendante des autres étapes d'ingestion. Pré-requis : une copie du dossier de stockage des pièces jointes de ThreatQ sur la machine d'ingestion, avec ses sous-dossiers (par exemple `5/c/62c3ce0f08db7de4f2441cc67b68b1`). Pour le trouver sur le serveur ThreatQ :

```bash
sudo find / -path "*5/c/62c3ce0f08db7de4f2441cc67b68b1*" 2>/dev/null
```

Le dossier de stockage est tout ce qui précède `5/c/...`.

- `FILES_DIR` dans `config.py` : chemin complet de la copie (`~` n'est pas accepté), ajouté devant le `path` de chaque fichier.
- Facultatif, dans `JSONtoOCTI_Files.py` : `REPORT_NAME_FIELD` (`"title"`), `TLP_OVERRIDE` (par exemple `{2: "AMBER"}`), `NO_TRIGGER_IMPORT` (`True`).

```bash
python3 JSONtoOCTI_Files.py            # essai à blanc : fichiers vérifiés
python3 JSONtoOCTI_Files.py --import   # import
```

- **Contrôle de l'essai à blanc :** `N files checked and ready (not sent)` (N = nombre de lignes de `<PREFIX>_files.jsonl`), `0 files not found on disk` et `0 files rejected by the integrity check`.
- **Contrôle de l'import :** `N files attached to their report` ; dans OpenCTI, le report contient le fichier sous son nom d'origine.
- **Reprise :** `--import --start-line N`, N = dernier `Line N` affiché.

## Le dossier OUTPUTS : logs et rapport

### Logs

Chaque lancement écrit toute sa sortie terminal dans un nouveau fichier, `OUTPUTS/<nom du script>_<AAAAMMJJ_HHMMSS>.log` (chemin donné en première ligne), ligne par ligne : si le script s'arrête avant la fin, le log contient tout ce qui a été affiché. `LOG_TO_FILE = False` le désactive.

- Format des lignes : `14:02:31  [INFO] Line 120000 / 2400000 (850 lines/s, ~45 min left)`. Étiquettes : `[INFO]`, `[WARNING]` (à regarder, le lancement continue), `[ERROR]` (une ligne ou un objet ignoré), `[STOP]` (le script s'arrête). Pour lister ce qui demande un coup d'œil : `grep -E "WARNING|ERROR|STOP" OUTPUTS/<fichier de log>`.
- `JSONtoOCTI_Indicators.py` n'affiche que les 5 premiers messages répétés de chaque sorte (`REPEAT_EXAMPLES`), les totaux sont sous `Repeated messages`.
- Conserver les logs des lancements de production : ils constituent la trace de la migration.

### Rapport des attack patterns (étape 5)

`OUTPUTS/<PREFIX>_attack_patterns_octi_check_<AAAAMMJJ_HHMMSS>.csv`, avec le même horodatage que le log du lancement. Séparateur `;`, UTF-8 avec BOM : il s'ouvre directement dans Excel ou Numbers. Une ligne par attack pattern ThreatQ, les non rattachés en premier, triés par `events_linked`.

| Colonne | Contenu |
|---|---|
| `status` | Voir l'[étape 5](#5-ingérer-les-autres-objets) |
| `tq_id`, `tq_name` | Id et nom ThreatQ |
| `mitre_id` | ID MITRE lu dans le nom (`T1059.001 - PowerShell` donne `T1059.001`) |
| `stix_id` | ID STIX envoyé par l'import |
| `octi_name`, `octi_author` | Nom et auteur trouvés dans OpenCTI (vides s'il n'est pas trouvé) |
| `octi_same_name` | ID MITRE des attack patterns actifs d'OpenCTI qui portent le même nom (souvent la remplaçante d'une technique révoquée) |
| `events_linked` | Events ThreatQ (futurs reports) liés : l'impact d'un cas non rattaché |

**Analyse :** garder les lignes `NOT_FOUND`, `REVOKED`, `OTHER_AUTHOR` et `NO_MITRE_ID` (les premières concentrent l'essentiel de l'impact) et décider avec les analystes : accepter tel quel, ou noter la technique de remplacement (`octi_same_name` est une piste, à confirmer sur le site MITRE ATT&CK). Les scripts ne remappent rien. Conserver le CSV comme trace.

## Dépannage

| Symptôme | Cause et solution |
|---|---|
| `[STOP] config.py not found` | Lancer le script depuis le dossier du projet, à côté de `config.py` |
| `error: unrecognized arguments: ...` | Option inconnue de ce script : vérifier avec `--help` |
| `UnicodeDecodeError` pendant l'extraction | L'objet est ignoré et listé sur la ligne `[ERROR] ... skipped, ThreatQ ids: ...` : transmettre la sortie complète pour analyse |
| `[STOP] Missing columns: ...` | Le schéma ThreatQ diffère de celui attendu : les requêtes doivent être adaptées |
| `Check: MISMATCH` | Objets ignorés (voir `[ERROR] ... skipped`) ou base modifiée pendant l'export |
| `[STOP] SOURCE_FILTER in config.py must be a dictionary` | Une clé par type, par exemple `{"indicator": ["<nom de la source>"]}` |
| `SSLError`, `CERTIFICATE_VERIFY_FAILED` | Certificat auto-signé ou interne : `OPENCTI_SSL_VERIFY = False` dans `config.py` |
| `[WARNING] Sending failed (attempt x/8) ...` | OpenCTI surchargé (504) ou coupure réseau : le script réessaie seul. Après 8 tentatives, reprendre avec `--start-line` |
| `[STOP] OpenCTI connection failed, needed by the attack pattern check` | Renseigner `OPENCTI_URL` et `OPENCTI_TOKEN`, ou lancer avec `--no-ap-check` |
| `[STOP] FILES_DIR not found: ...` | Renseigner `FILES_DIR` dans `config.py` (voir l'étape 9) |
| `No module named pip` | Installer le paquet système `python3-pip` |
