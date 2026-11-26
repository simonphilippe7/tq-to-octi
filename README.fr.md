# TQtoOCTI : migration ThreatQ vers OpenCTI

Scripts Python pour migrer une base **ThreatQuotient (ThreatQ)** vers **OpenCTI**, en deux étapes indépendantes :

1. **Extraction** (`TQtoJSON_*.py`) : requêtes en lecture seule sur la base MariaDB de ThreatQ, écrites dans des fichiers JSON Lines.
2. **Ingestion** (`JSONtoOCTI_*.py`) : les fichiers JSON Lines sont convertis en STIX 2.1 et envoyés à OpenCTI par son API HTTPS (pycti). RabbitMQ n'est jamais utilisé.

Les ID STIX sont déterministes : relancer une étape met à jour les objets déjà importés, sans jamais créer de doublon.

Les scripts affichent leurs messages en anglais : les messages à vérifier sont donc cités en anglais, mot pour mot.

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
- [Réutiliser les scripts pour une autre migration](#réutiliser-les-scripts-pour-une-autre-migration)

## Ce qui est migré

| ThreatQ | OpenCTI | Scripts |
|---|---|---|
| Indicateurs (hors Expired) | Indicateur + observable (`based-on`), `indicates` vers malware / intrusion set, IP `located-at` pays | `TQtoJSON_Indicators.py`, `JSONtoOCTI_Indicators.py` |
| Indicateurs au statut Expired | Indicateurs révoqués | mêmes scripts, `EXPORT_EXPIRED = True` |
| Identities | Organizations | `TQtoJSON_Objects.py`, `JSONtoOCTI_Objects.py` |
| Adversaries | Intrusion Sets | idem |
| Attack patterns | Rattachés aux attack patterns MITRE ATT&CK existants par leur ID (`Txxxx`), envoyés comme objets minimaux | idem |
| Malware | Malware (nom ThreatQ brut), `uses` vers l'attack pattern | idem |
| Signatures (YARA) | Indicateurs YARA | idem |
| Incidents | Incidents, `targets` vers l'organisation, `attributed-to` vers l'intrusion set | idem |
| Vulnérabilités | CVE enrichies uniquement de labels, références externes et TLP (jamais de description ni de CVSS), restreintes par `SOURCE_FILTER` | idem |
| Events | Reports, avec leurs objets liés (indicateurs, attack patterns, intrusion sets, malwares, CVE) | idem |
| Pièces jointes | Un report par fichier, le fichier attaché sous son nom d'origine | `TQtoJSON_Objects.py`, `JSONtoOCTI_Files.py` |
| Campaigns, courses of action | Non migrés | |

Règles principales :

- **Auteur :** la première source (la plus ancienne) de chaque indicateur (`author_name` s'il n'en a pas). `author_name` pour tous les autres objets, sauf les attack patterns (envoyés sans auteur, ils gardent celui de MITRE).
- **TLP :** le TLP le plus restrictif des sources, sauf si l'objet a un attribut TLP, qui l'emporte. Pour les vulnérabilités, c'est le plus restrictif des deux qui est retenu. `TLP:AMBER+STRICT` est géré.
- **Labels :** les tags ThreatQ, et les attributs listés dans `LABEL_ATTRIBUTES` (`préfixe:valeur`).
- **Données telles quelles :** les valeurs ThreatQ sont migrées sans nettoyage ni normalisation (hors renommages listés dans `ADVERSARY_RENAME` et `COUNTRY_RENAME`).

## Organisation du dépôt

```
TQtoOCTI/
├── README.md                     page d'accueil (anglais)
├── README.fr.md                  cette page (français)
├── TQtoJSON_Indicators.py        indicateurs ThreatQ -> JSON/<PREFIX>_indicators*.jsonl
├── TQtoJSON_Objects.py           autres objets ThreatQ -> JSON/<PREFIX>_<type>.jsonl
├── JSONtoOCTI_Indicators.py      JSON/<PREFIX>_indicators*.jsonl -> OpenCTI
├── JSONtoOCTI_Objects.py         JSON/<PREFIX>_<type>.jsonl -> OpenCTI (+ contrôle des attack patterns)
├── JSONtoOCTI_Files.py           JSON/<PREFIX>_files.jsonl + fichiers des pièces jointes sur disque -> OpenCTI
├── JSON/                         fichiers JSON Lines, créé par l'extraction (non versionné)
└── OUTPUTS/                      log de chaque lancement et rapport CSV, créé par les scripts (non versionné)
```

`<PREFIX>` est la valeur de `FILE_PREFIX`. Tous les scripts se lancent **depuis ce dossier**.

## Pré-requis

Les scripts tournent sur deux types de machines, éventuellement la même.

**Machine d'extraction** (`TQtoJSON_*.py`) : une machine qui accède à la base MariaDB de ThreatQ (ce peut être le serveur ThreatQ). Sans accès à la base, l'extraction peut tourner sur une copie locale : voir [Facultatif : travailler sans accès à la base ThreatQ](#facultatif--travailler-sans-accès-à-la-base-threatq).

- Python 3.6 ou plus récent
- PyMySQL : `python3 -m pip install --user "PyMySQL==1.0.2"`
  - 1.0.2 est la dernière version compatible avec Python 3.6. Avec Python 3.7 ou plus, une version récente convient aussi.
  - Sans accès internet : `pip3 download "PyMySQL==1.0.2" --no-deps -d wheels` sur une autre machine, copier le fichier `.whl`, puis `python3 -m pip install --user PyMySQL-1.0.2-py3-none-any.whl`.
  - Si `python3 -m pip` répond `No module named pip`, installer d'abord le paquet système `python3-pip`.
- MariaDB 10.5 ou plus récent sur le serveur de base de données (les requêtes utilisent `JSON_ARRAYAGG` avec `ORDER BY`) : voir l'[étape 0](#0-vérifier-le-serveur-de-base-de-données)
- Une base ou un serveur en latin1 par défaut (le défaut de MariaDB 10.5) est géré : les textes regroupés par les requêtes sont envoyés en hexadécimal puis décodés par les scripts. Rien à modifier.
- Avec Python 3.6, lancer les scripts avec `PYTHONIOENCODING=utf-8` : sinon un nom accentué dans la sortie peut arrêter le script quand le terminal n'est pas en UTF-8 (cron, sudo...). Les fichiers JSON sont toujours écrits en UTF-8. Les commandes ci-dessous l'incluent.
- Plusieurs Go d'espace disque libre pour les indicateurs d'une base de production complète.
- Lancer l'extraction en dehors des heures de travail ou sur une copie de la base : les requêtes lisent toute la base (plusieurs heures pour les indicateurs).

**Machine d'ingestion** (`JSONtoOCTI_*.py`) : une machine qui accède à l'instance OpenCTI.

- Python 3.10 ou plus récent (testé avec Python 3.12) : pycti 7.x ne s'installe pas sur les versions plus anciennes
- `pip install stix2 python-dateutil "pycti==<version exacte de l'instance OpenCTI>"`

**Les deux machines :** un dossier `JSON` à côté des scripts, créé par les scripts d'extraction s'il n'existe pas. Sur la machine d'ingestion, y copier les fichiers produits par l'extraction.

## Facultatif : travailler sans accès à la base ThreatQ

Si aucune machine ne peut accéder à la base ThreatQ (pas d'accès réseau, pas de compte sur la base...), l'extraction peut tourner sur une copie : l'administrateur ThreatQ exporte toute la base dans un fichier SQL, qui est chargé dans un MariaDB local sous Docker. Les scripts d'extraction lisent alors cette copie. Le reste de la procédure ne change pas.

### Exporter la base (administrateur ThreatQ)

Sur le serveur ThreatQ, avec un compte qui peut lire la base (`mysqldump` si la commande `mariadb-dump` n'existe pas) :

```bash
mariadb-dump -u <utilisateur> -p --single-transaction <base> | gzip > threatq_dump.sql.gz
```

- `--single-transaction` exporte une copie cohérente sans verrouiller les tables InnoDB : ThreatQ continue de tourner.
- Le fichier peut être très volumineux sur une base de production : vérifier d'abord l'espace disque libre.
- Demander aussi le nom de la base, le résultat de `SELECT VERSION();` (voir l'[étape 0](#0-vérifier-le-serveur-de-base-de-données)) et, si les pièces jointes sont migrées (étape 9), une copie du dossier de stockage des pièces jointes : les fichiers ne sont pas dans la base.

### Charger la copie en local : Docker, MariaDB et phpMyAdmin

Pré-requis : Docker (Docker Desktop sur macOS ou Windows, Docker Engine sur Linux), et de l'espace disque libre pour l'export et pour la base (la base prend plus de place que l'export compressé).

Utiliser la version de MariaDB donnée par `SELECT VERSION();` (par exemple `mariadb:10.5.19`, ou `mariadb:10.5`) : même comportement que la source, y compris le jeu de caractères latin1 par défaut.

```bash
# MariaDB, accessible depuis cette machine uniquement
docker network create tq
docker run -d --name mariadb --network tq \
  -e MARIADB_ROOT_PASSWORD=<mot de passe> \
  -p 127.0.0.1:3306:3306 -v tq_mariadb:/var/lib/mysql \
  mariadb:10.5 --max-allowed-packet=1G
docker logs -f mariadb    # attendre le dernier "ready for connections" (après "MariaDB init process done"), puis Ctrl+C

# Créer la base et charger l'export (long sur une base complète)
docker exec -i mariadb mariadb -uroot -p<mot de passe> -e "CREATE DATABASE <base>"
gunzip -c threatq_dump.sql.gz | docker exec -i mariadb mariadb -uroot -p<mot de passe> <base>

# Facultatif : phpMyAdmin pour parcourir les tables, sur http://localhost:8080 (utilisateur root)
docker run -d --name phpmyadmin --network tq -e PMA_HOST=mariadb -p 127.0.0.1:8080:80 phpmyadmin
```

- Charger l'export en ligne de commande, pas avec phpMyAdmin : son import est limité en taille et ne convient pas à un fichier aussi volumineux. phpMyAdmin sert seulement à parcourir les tables et à lancer des requêtes en lecture seule.
- Pour suivre la progression du chargement : `pv threatq_dump.sql.gz | gunzip | docker exec -i mariadb mariadb -uroot -p<mot de passe> <base>` (`pv` doit être installé).
- Les ports sont limités à `127.0.0.1` : la copie contient les données du client et n'est pas accessible depuis le réseau.
- Erreur `The user specified as a definer ('<utilisateur>'@'localhost') does not exist` : une vue de l'export fait référence à un utilisateur ThreatQ absent du serveur local. Le créer : `docker exec -i mariadb mariadb -uroot -p<mot de passe> -e "CREATE USER IF NOT EXISTS '<utilisateur>'@'localhost'"`.
- La base est conservée dans le volume `tq_mariadb` : `docker stop mariadb` puis `docker start mariadb` ne demandent pas de la recharger.

### Utiliser la copie

- Étape 0 : lancer les contrôles dans le conteneur : `docker exec -it mariadb mariadb -uroot -p <base>`.
- Étape 1 : dans le bloc `DB` des scripts `TQtoJSON_*.py` : `host` = `127.0.0.1`, `port` = `3306`, `user` = `root`, `password` et `database` comme ci-dessus.
- Les étapes 2, 4 et 6 tournent sur cette machine. Elle peut aussi être la machine d'ingestion.
- Étape 9 : `FILES_DIR` = chemin complet de la copie du dossier de stockage des pièces jointes.
- À la fin de la migration, supprimer la copie : `docker rm -f phpmyadmin mariadb`, `docker volume rm tq_mariadb`, `docker network rm tq`, et le fichier d'export.

## Avant de commencer : l'instance OpenCTI

| Pré-requis | Obligatoire | Pourquoi |
|---|---|---|
| **Connecteur MITRE ATT&CK** exécuté entièrement | **Oui**, avant l'étape 5 | Les attack patterns sont envoyés comme objets minimaux (nom + ID MITRE). Ils fusionnent avec les techniques MITRE déjà présentes dans OpenCTI, qui gardent leur description et leur auteur. Sans elles, l'import crée des attack patterns sans description, et le contrôle des attack patterns les signale tous en `NOT_FOUND` |
| **Connecteur CVE** (NVD) exécuté | Conseillé, avant l'étape 5, si les vulnérabilités sont migrées | Les CVE ne portent que des labels, des références externes et un TLP. Elles fusionnent par leur nom avec la CVE déjà présente. Sans ce connecteur, les CVE sont créées avec ce seul contenu, jusqu'à ce que le connecteur CVE les complète |
| Un utilisateur dédié et son token d'API | Oui | Utilisateur technique pour l'ingestion (groupe Connectors, rôle Connector) |
| Un `connector_id` | Oui | Un UUID unique : `python3 -c "import uuid; print(uuid.uuid4())"`, le même dans les trois scripts `JSONtoOCTI_*.py` |

Le contrôle des attack patterns de l'étape 5 confirme le premier pré-requis : sa première ligne donne le nombre d'attack patterns trouvés dans OpenCTI, qui ne doit pas être 0.

> Non vérifié : la façon dont OpenCTI fusionne une CVE existante avec la CVE envoyée par les scripts (marquage, auteur, niveau de confiance). À tester sur une instance de test avant l'import en production.

## Configuration

Chaque script se configure avec les variables en tête de fichier. Les principales :

| Variable | Scripts | Rôle |
|---|---|---|
| `FILE_PREFIX` | tous | Préfixe des fichiers JSON Lines et CSV : `<PREFIX>_<type>.jsonl`. **Même valeur dans tous les scripts** |
| `JSON_DIR` | tous | Dossier des fichiers JSON Lines (`JSON`) |
| `DB` | `TQtoJSON_*.py` | Accès à la base : `host`, `port`, `user`, `password`, `database` |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Seuls les objets qui ont l'une de ces sources ThreatQ sont exportés, avec le seul contenu de ces sources. `{}` / `[]` = pas de filtre |
| `EXCLUDE`, `ONLY` | `TQtoJSON_Objects.py` | Types d'objets ignorés / exportés seuls (codes `object_definitions`) |
| `url`, `token`, `connector_id` | `JSONtoOCTI_*.py` | Connexion à OpenCTI |
| `author_name` | `JSONtoOCTI_*.py` | Nom de l'organisation, **même valeur dans les trois scripts** : auteur des objets (indicateurs : seulement ceux sans source ThreatQ) et nom du connecteur dans OpenCTI (`<author_name> ThreatQ Import`) |
| `DRY_RUN` | `TQtoJSON_Objects.py`, `JSONtoOCTI_*.py` | `True` : tout est vérifié et construit, rien n'est envoyé à OpenCTI ni exporté (le rapport CSV de l'étape 5 est quand même écrit). Les scripts `JSONtoOCTI_*.py` sont livrés avec `DRY_RUN = True` : passer à `False` pour l'import réel |
| `TEST_LIMIT` | la plupart | `0` = tout, `N` = les N premières lignes ou premiers objets (test) |
| `START_LINE` | `JSONtoOCTI_*.py` | Reprise après un plantage (voir chaque étape) |
| `BATCH_SIZE` | `JSONtoOCTI_Indicators.py`, `JSONtoOCTI_Objects.py` | Nombre d'objets STIX distincts par bundle envoyé (`1000`) : un objet répété dans un lot, comme l'auteur, ne compte qu'une fois. Le baisser (par exemple à `750`) si les erreurs `504` reviennent souvent |
| `AP_CHECK`, `MITRE_AUTHOR`, `AP_LOG_TOP` | `JSONtoOCTI_Objects.py` | Contrôle des attack patterns (voir l'[étape 5](#5-ingérer-les-autres-objets)) |
| `OUTPUT_DIR`, `LOG_TO_FILE` | tous | Dossier des logs et du rapport CSV (`OUTPUTS`), créé s'il n'existe pas. `LOG_TO_FILE = False` : pas de fichier de log |
| `PYCTI_LOG_LEVEL` | `JSONtoOCTI_Objects.py` | Lignes de log propres à pycti (`"warning"` par défaut, `"info"` pour les afficher) |

> **Ne jamais versionner un script configuré.** Dans le dépôt, la connexion (`url`, `token`, `connector_id`), les accès à la base, `author_name`, `FILE_PREFIX` et `FILES_DIR` restent à `CHANGEME`, et les listes propres à un client (`SOURCE_FILTER`, `ADVERSARY_RENAME`, `LABEL_ATTRIBUTES`...) restent génériques.

## Étapes de la migration

Ordre général : indicateurs non révoqués, puis autres objets, puis indicateurs expirés, puis mise à jour des reports. Les fichiers (étape 9) sont indépendants des autres étapes d'ingestion.

Chaque lancement écrit toute sa sortie terminal dans `OUTPUTS/` (voir [Logs](#logs)) : inutile de rediriger la sortie.

| Étape | Machine | Script |
|---|---|---|
| 0. Vérifier le serveur de base de données | extraction | SQL |
| 1. Accès à la base | extraction | configuration |
| 2. Extraire les indicateurs non révoqués | extraction | `TQtoJSON_Indicators.py` |
| 3. Ingérer les indicateurs non révoqués | ingestion | `JSONtoOCTI_Indicators.py` |
| 4. Extraire les autres objets | extraction | `TQtoJSON_Objects.py` |
| 5. Ingérer les autres objets | ingestion | `JSONtoOCTI_Objects.py` |
| 6. Extraire les indicateurs expirés | extraction | `TQtoJSON_Indicators.py` |
| 7. Ingérer les indicateurs expirés | ingestion | `JSONtoOCTI_Indicators.py` |
| 8. Mettre à jour les reports | ingestion | `JSONtoOCTI_Objects.py` |
| 9. Ingérer les pièces jointes | ingestion | `JSONtoOCTI_Files.py` |

### 0. Vérifier le serveur de base de données

En lecture seule, côté extraction. Se connecter à la base ThreatQ avec `mariadb -u <utilisateur> -p <base>` (ou `mysql ...` si la commande `mariadb` n'existe pas). Si la base tourne dans un conteneur, lancer la commande à l'intérieur (`docker exec -it <conteneur> ...`). Puis :

```sql
SELECT VERSION();
SELECT JSON_ARRAYAGG(x ORDER BY x) FROM (SELECT 2 AS x UNION ALL SELECT 1) t;
```

Résultat attendu : une version 10.5 ou plus (par exemple `10.5.19-MariaDB`), et `[1,2]` pour la seconde requête. Une erreur sur la seconde requête signifie que les requêtes doivent être adaptées : ne pas lancer l'extraction.

`mariadb --version` ou `mysql --version` donne la version du client, pas celle du serveur. Seul `SELECT VERSION()` fait foi.

### 1. Accès à la base

Soit travailler directement sur la base ThreatQ, soit charger un export SQL de la base dans une instance MariaDB (10.5 ou plus) : voir [Facultatif : travailler sans accès à la base ThreatQ](#facultatif--travailler-sans-accès-à-la-base-threatq). Renseigner le bloc `DB` de `TQtoJSON_Indicators.py` et `TQtoJSON_Objects.py` : `user`, `password` et `database`.

### 2. Extraire les indicateurs non révoqués

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- Premier lancement conseillé sur une nouvelle machine : `TEST_LIMIT = 50` (quelques secondes, valide Python, PyMySQL et l'accès à la base).
- Réglages pour l'export complet : `TEST_LIMIT = 0`, `EXPORT_EXPIRED = False`, `SOURCE_FILTER = []` (sauf si seules certaines sources sont migrées).
- Fichier produit : `JSON/<PREFIX>_indicators.jsonl`.
- **Contrôle :** `Check: OK` et `Scope check: OK` à la fin de la sortie, et aucune ligne `ERRORS` ou `WARNING`.
- **Erreurs de lecture :** un indicateur illisible n'arrête pas le script. Il est journalisé (`[ERROR] indicator <id>: skipped ...`), l'export continue, et le bilan liste les id ThreatQ ignorés sur la ligne `ERRORS: ...` (`Check` affiche alors `MISMATCH`). Un champ illisible est signalé par une ligne `[WARN]` et laissé vide. Dans les deux cas, conserver le fichier de log du lancement pour analyse.

### 3. Ingérer les indicateurs non révoqués

```bash
python3 JSONtoOCTI_Indicators.py
```

- Réglages : `path = os.path.join(JSON_DIR, FILE_PREFIX + "_indicators.jsonl")`, `START_LINE = 0`.
- **Essai à blanc d'abord** avec `DRY_RUN = True` (valeur par défaut) : aucune connexion à OpenCTI, rien n'est envoyé. La sortie affiche `Mode DRY_RUN (nothing sent): JSON/<PREFIX>_indicators.jsonl`, et le bilan donne `N bundles ready (not sent). Objects by type ...`. Puis `DRY_RUN = False` pour l'import.
- **Contrôle :** le bilan affiche `N bundles sent. Objects sent by type ...`, puis une ligne par type (indicateurs, observables, relations, auteurs...). Un objet présent dans plusieurs bundles (auteur, intrusion set ou pays partagé par beaucoup d'indicateurs) est compté dans chacun.
- **Reprise après un plantage :** mettre `START_LINE` sur l'avant-dernier `Line N` affiché, puis relancer.

### 4. Extraire les autres objets

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Objects.py
```

- Réglages : `TEST_LIMIT = 0`, `DRY_RUN = False`, `ONLY = set()`. `DRY_RUN = True` affiche seulement le plan (types, tables trouvées, volumes).
- Fichiers produits dans `JSON/`, un par type ayant des objets :
  - `<PREFIX>_organizations.jsonl`
  - `<PREFIX>_intrusion_sets.jsonl`
  - `<PREFIX>_attack_patterns.jsonl`
  - `<PREFIX>_malwares.jsonl`
  - `<PREFIX>_yara.jsonl`
  - `<PREFIX>_incidents.jsonl`
  - `<PREFIX>_vulnerabilities.jsonl`
  - `<PREFIX>_reports.jsonl`
  - `<PREFIX>_files.jsonl` (ingéré à l'étape 9)
- **Vulnérabilités :** sans filtre, toutes les vulnérabilités sont exportées avec le contenu de toutes leurs sources (NVD...). Pour les restreindre : `SOURCE_FILTER = {"vulnerability": ["<nom de la source>"]}`. Seules les vulnérabilités qui ont cette source sont exportées, avec uniquement les valeurs d'attributs et les descriptions de cette source. La sortie affiche alors `Source filter vulnerability: <nom> (id <id>)`, et la ligne du plan se termine par `| only sources: <nom>`. Un nom absent de la table `sources` de ThreatQ arrête le script (`[STOP] SOURCE_FILTER ...: sources not found in the sources table`). Pour ne pas exporter les vulnérabilités, ajouter `"vulnerability"` à `EXCLUDE`.
- **Contrôle :** `OK` pour chaque type dans la section `Global summary`, et aucune ligne `ERRORS` ou `WARNING`.
- **Erreurs de lecture :** même fonctionnement qu'à l'étape 2 (`[ERROR] <type> <id>: object skipped ...`, id ThreatQ listés sur la ligne `ERRORS: ...` de chaque type).
- **Relancer certains types seulement :** `ONLY = {"<code>", ...}` avec les codes `object_definitions` affichés dans le plan (par exemple `ONLY = {"adversary"}`).

### 5. Ingérer les autres objets

Pré-requis : étape 3 terminée (les reports référencent les indicateurs déjà présents dans OpenCTI) et [connecteur MITRE ATT&CK](#avant-de-commencer--linstance-opencti) exécuté.

```bash
python3 JSONtoOCTI_Objects.py
```

Réglages : `INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl"]`, `ONLY = []`, `START_LINE = 0`, `TEST_LIMIT = 0`, `AP_CHECK = True`.

Types envoyés dans cet ordre : organizations, intrusion_sets, attack_patterns, malwares, yara, incidents, vulnerabilities, reports. Un fichier absent est ignoré avec un avertissement (`[WARN] JSON/<PREFIX>_<type>.jsonl not found: <type> skipped ...`), sauf pour un type listé dans `ONLY`, qui arrête le script.

**5a. Essai à blanc et contrôle des attack patterns (avant le premier import)**

Lancer d'abord avec `DRY_RUN = True`. Rien n'est envoyé, mais le script se connecte à OpenCTI **en lecture seule** pour le contrôle des attack patterns : `url` et `token` doivent être renseignés.

Chaque attack pattern ThreatQ est recherché dans OpenCTI par l'ID STIX que l'import enverra (calculé à partir de son ID MITRE) :

```
=== attack pattern check (read-only): N attack patterns in OpenCTI, M revoked
Attack pattern check (status, attack patterns, links to events):
  NOT_FOUND ...
Authors of the attack patterns found in OpenCTI: The MITRE Corporation N
[WARN] NOT_FOUND: ... attack patterns, ... events, not in OpenCTI, the import creates a new attack pattern. Most linked:
All attack patterns: OUTPUTS/<PREFIX>_attack_patterns_octi_check_<YYYYMMDD_HHMMSS>.csv
```

| Statut | Signification | Que faire |
|---|---|---|
| `OK` | Rattaché à l'attack pattern MITRE | Rien |
| `RENAMED` | Rattaché (même ID), mais le nom ThreatQ diffère du nom OpenCTI | Rien, le lien est correct |
| `NOT_FOUND` | Aucun attack pattern avec cet ID dans OpenCTI (technique révoquée ou PRE-ATT&CK, faute de frappe...) : l'import crée un nouvel attack pattern sans description | Revoir la liste avec les analystes |
| `REVOKED` | Trouvé, mais révoqué dans OpenCTI : les reports pointeront vers lui | Idem |
| `OTHER_AUTHOR` | Trouvé, mais pas créé par `MITRE_AUTHOR` : créé par un autre connecteur ou par un import précédent | `0` attendu sur une instance où seul le connecteur MITRE crée des attack patterns |
| `NO_MITRE_ID` | Pas d'ID MITRE dans le nom ThreatQ (par exemple une tactique `TA0002 - Execution`) : l'import crée un attack pattern au nom ThreatQ | Revoir la liste avec les analystes |

- Lancer ce contrôle **avant le premier import** : ensuite, les attack patterns créés par l'import existent dans OpenCTI et ressortent en `OTHER_AUTHOR`.
- Les techniques dépréciées par MITRE sont importées par le connecteur MITRE : elles ressortent en `OK`.
- `MITRE_AUTHOR = ""` désactive le contrôle de l'auteur (instance où plusieurs connecteurs créent des attack patterns). `AP_CHECK = False` désactive tout le contrôle.
- `AP_LOG_TOP` fixe le nombre d'attack patterns affichés par statut (`0` = tableau seul). Ils sont tous dans le CSV : voir [Le dossier OUTPUTS](#le-dossier-outputs--logs-et-rapport).
- Contrôler aussi le bilan : une ligne `vulnerabilities with TLP <TLP>: N` par TLP, et la ligne `attack pattern check: ...` (ou `all linked`).

**5b. Import**

Puis `DRY_RUN = False`. Le contrôle est refait avant tout envoi.

- À cette étape, les reports ne référencent que les indicateurs non révoqués (les liens vers des indicateurs expirés sont comptés, pas créés : voir l'étape 8).
- Noter la ligne `N indicators linked to the reports, M found` du log : elle sera comparée à l'étape 8.
- Le bilan donne le nombre de bundles et les objets envoyés par type (`... STIX objects sent in N bundles. Objects by type ...`), l'auteur étant compté une fois par bundle.
- **Reprise après un plantage :** `ONLY = [type en cours et types suivants]`, `START_LINE` = avant-dernier `Line N` affiché (`START_LINE` ne s'applique qu'au premier type de `ONLY`), puis relancer.

### 6. Extraire les indicateurs expirés

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- Réglage : `EXPORT_EXPIRED = True`.
- Fichier produit : `JSON/<PREFIX>_indicators_expired.jsonl`.
- **Contrôle :** `Check: OK` et `Scope check: OK` à la fin de la sortie, et aucune ligne `ERRORS` ou `WARNING` (voir l'étape 2).

### 7. Ingérer les indicateurs expirés

```bash
python3 JSONtoOCTI_Indicators.py
```

- Réglages : `path = os.path.join(JSON_DIR, FILE_PREFIX + "_indicators_expired.jsonl")`, `START_LINE = 0`, `DRY_RUN = False` (un essai à blanc est possible avant, comme à l'étape 3).
- Les indicateurs sont importés comme révoqués.

### 8. Mettre à jour les reports

Relie les reports aux indicateurs expirés. Pré-requis : étape 7 terminée.

```bash
python3 JSONtoOCTI_Objects.py
```

Réglages dans `JSONtoOCTI_Objects.py` :

```python
INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl", FILE_PREFIX + "_indicators_expired.jsonl"]
ONLY = ["reports"]
START_LINE = 0
TEST_LIMIT = 0
DRY_RUN = False
```

Les reports sont renvoyés avec tous leurs indicateurs. Leurs ID sont déterministes : les reports existants sont mis à jour, aucun doublon n'est créé.

- **Contrôle dans le log :**
  - `N indicators linked to the reports, M found` : M plus élevé qu'à l'étape 5
  - `links report -> indicator missing from INDICATOR_FILES ...` : nettement plus bas qu'à l'étape 5 (un reste est normal : types d'indicateurs non gérés par l'ingestion)
- **Contrôle dans OpenCTI :** ouvrir un report lié à un indicateur expiré, l'indicateur révoqué doit apparaître dans son contenu.
- Ensuite, remettre les valeurs par défaut : `ONLY = []`, `INDICATOR_FILES = [FILE_PREFIX + "_indicators.jsonl"]`.

### 9. Ingérer les pièces jointes

```bash
python3 JSONtoOCTI_Files.py
```

Pré-requis : une copie du dossier de stockage des pièces jointes de ThreatQ sur la machine d'ingestion, en gardant ses sous-dossiers (par exemple `5/c/62c3ce0f08db7de4f2441cc67b68b1`). Cette étape ne dépend pas des autres étapes d'ingestion.

Pour trouver le dossier de stockage sur le serveur ThreatQ (lecture seule) :

```bash
sudo find / -path "*5/c/62c3ce0f08db7de4f2441cc67b68b1*" 2>/dev/null
```

Le dossier de stockage correspond à tout ce qui précède `5/c/...` dans le résultat.

Réglages dans `JSONtoOCTI_Files.py` :

- `FILES_DIR` : chemin complet de la copie sur la machine qui lance le script (`~` n'est pas accepté). Il est ajouté devant le chemin relatif (`path`) de chaque fichier : `FILES_DIR = "/var/log/threatq"` donne `/var/log/threatq/5/c/62c3ce0f08db7de4f2441cc67b68b1`. Tant qu'il vaut `CHANGEME`, le script s'arrête avec `[STOP] FILES_DIR not found: CHANGEME ...`.
- `CHECK_SIZE = True`, `CHECK_HASH = True`, `START_LINE = 0`.
- Facultatif : `REPORT_NAME_FIELD` (`"title"` par défaut), `TLP_OVERRIDE` (`{}` par défaut, par exemple `{2: "AMBER"}`), `NO_TRIGGER_IMPORT` (`True` par défaut).

Premier lancement avec `DRY_RUN = True` (valeur par défaut, rien n'est envoyé) : vérifie que chaque fichier est présent et intact (taille et hash).

- **Contrôle :**
  - `N files checked and ready (not sent)`, N = nombre de lignes de `<PREFIX>_files.jsonl`
  - `0 files not found on disk` et `0 files rejected by the integrity check`

Puis `DRY_RUN = False` pour l'import réel : un report par fichier, le fichier attaché sous son nom d'origine.

- **Contrôle :** `N files attached to their report` dans la sortie, puis rechercher le titre du report dans OpenCTI : le fichier doit être attaché sous son nom d'origine.
- **Reprise après un plantage :** `START_LINE` = dernier `Line N` affiché, puis relancer.

## Le dossier OUTPUTS : logs et rapport

`OUTPUTS/` (`OUTPUT_DIR`) est créé par les scripts s'il n'existe pas. Il contient le log de chaque lancement et le rapport CSV de l'étape 5.

### Logs

Chaque lancement de chaque script écrit toute sa sortie terminal (messages, avertissements, erreurs, erreurs Python) dans un nouveau fichier, tout en continuant à l'afficher :

```
OUTPUTS/<nom du script>_<AAAAMMJJ_HHMMSS>.log      par exemple OUTPUTS/TQtoJSON_Objects_20261124_091503.log
```

- Un fichier par lancement, nommé d'après le script et sa date et heure de démarrage (horloge de la machine) : un nouveau lancement n'écrase jamais un log précédent.
- La première ligne de la sortie donne le chemin du fichier : `Log file: OUTPUTS/...`.
- Le fichier est écrit ligne par ligne : après un plantage, il contient tout ce qui a été affiché jusqu'au plantage.
- `LOG_TO_FILE = False` le désactive.
- Conserver les logs des lancements de production : ils constituent la trace de la migration (volumes, contrôles, id ThreatQ des objets ignorés).

### `<PREFIX>_attack_patterns_octi_check_<AAAAMMJJ_HHMMSS>.csv` (étape 5)

Un fichier par lancement, avec le même horodatage que le fichier de log du lancement (par exemple `OUTPUTS/JSONtoOCTI_Objects_20261124_091503.log` et `OUTPUTS/<PREFIX>_attack_patterns_octi_check_20261124_091503.csv`) : un nouveau lancement n'écrase jamais un rapport précédent.

Une ligne par attack pattern ThreatQ, comparé aux **attack patterns de l'instance OpenCTI**. Le fichier utilise le séparateur `;` et l'UTF-8 avec BOM : il s'ouvre directement dans Excel ou Numbers. Les lignes non rattachées viennent en premier, triées par nombre d'events liés.

| Colonne | Contenu |
|---|---|
| `status` | `NOT_FOUND`, `REVOKED`, `OTHER_AUTHOR`, `NO_MITRE_ID`, `RENAMED` ou `OK` (voir l'[étape 5](#5-ingérer-les-autres-objets)) |
| `tq_id`, `tq_name` | Id et nom ThreatQ de l'attack pattern |
| `mitre_id` | ID MITRE lu dans le nom ThreatQ (`T1059.001 - PowerShell` donne `T1059.001`) |
| `stix_id` | ID STIX envoyé par l'import |
| `octi_name`, `octi_author` | Nom et auteur de l'attack pattern trouvé dans OpenCTI (vides s'il n'est pas trouvé) |
| `octi_same_name` | ID MITRE des attack patterns actifs d'OpenCTI qui portent le même nom. Pour une technique révoquée, c'est souvent sa remplaçante |
| `events_linked` | Nombre d'events ThreatQ (futurs reports) liés à l'attack pattern : l'impact d'un cas non rattaché |

**Comment l'analyser :**

1. Regarder d'abord le tableau du log. Sur une nouvelle instance où seul le connecteur MITRE crée des attack patterns, `OTHER_AUTHOR` doit valoir `0` (et en général `REVOKED` aussi). `NOT_FOUND` et `NO_MITRE_ID` sont les cas à revoir (techniques révoquées ou PRE-ATT&CK, tactiques).
2. Dans le CSV, garder les lignes `NOT_FOUND`, `REVOKED`, `OTHER_AUTHOR` ou `NO_MITRE_ID`. Elles viennent en premier, triées par `events_linked` : les premières lignes concentrent l'essentiel de l'impact.
3. Pour chaque ligne, décider avec les analystes : accepter (l'import crée l'attack pattern avec le nom ThreatQ), ou noter la technique de remplacement (`octi_same_name` est une piste, à confirmer sur le site MITRE ATT&CK). Les scripts ne remappent rien : la décision est documentée, pas appliquée.
4. Conserver le CSV du lancement dans `OUTPUTS/` : il documente ce qui a été importé tel quel.

## Dépannage

| Symptôme | Cause et solution |
|---|---|
| `UnicodeDecodeError` pendant l'extraction | Géré depuis le transfert des textes en hexadécimal. Si l'erreur apparaît quand même, l'objet est ignoré et listé sur la ligne `ERRORS: ...` : transmettre la sortie complète pour analyse |
| `[STOP] Missing columns: ...` | Le schéma ThreatQ diffère de celui attendu : les requêtes doivent être adaptées |
| `Check: MISMATCH` | Objets ignorés (voir la ligne `ERRORS`) ou base modifiée pendant l'export |
| `[WARN] Sending failed (attempt x/8) ... -> retrying in N s` | OpenCTI surchargé (504) ou coupure réseau : le script réessaie seul. Après 8 tentatives, reprendre avec `START_LINE` |
| `[STOP] OpenCTI connection failed, needed by the attack pattern check` | `DRY_RUN = True` avec `AP_CHECK = True` a besoin de `url` et `token`. Les renseigner, ou mettre `AP_CHECK = False` |
| `[STOP] FILES_DIR not found: ...` | `FILES_DIR` de `JSONtoOCTI_Files.py` non renseigné ou faux : chemin complet de la copie du dossier de stockage des pièces jointes (voir l'étape 9) |
| `No module named pip` | Installer le paquet système `python3-pip` |

## Réutiliser les scripts pour une autre migration

Les scripts sont livrés génériques : `CHANGEME` pour la connexion, la base et les préfixes, aucun filtre de source, aucun renommage. Pour les adapter à une base ThreatQ :

| Variable | Scripts | À adapter |
|---|---|---|
| `DB["database"]` | `TQtoJSON_*.py` | Nom de la base ThreatQ |
| `FILE_PREFIX` | tous | Préfixe des fichiers, identique partout |
| `author_name` | `JSONtoOCTI_*.py` | Auteur des objets et nom du connecteur |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Sources à conserver (par exemple la source des vulnérabilités enrichies par le client) |
| `EXCLUDE`, `FILE_NAMES` | `TQtoJSON_Objects.py` | Types d'objets à migrer et noms des fichiers |
| `LABEL_ATTRIBUTES` | `JSONtoOCTI_*.py` | Attributs ThreatQ transformés en labels, y compris les attributs propres au client |
| `ADVERSARY_RENAME`, `COUNTRY_RENAME` | `JSONtoOCTI_*.py` | Renommages des noms écrits de plusieurs façons |
| `STATUS_POLICY` | `JSONtoOCTI_Indicators.py` | Traitement de chaque statut d'indicateur ThreatQ |
| `CONTENT_TYPES`, `TLP_OVERRIDE` | `JSONtoOCTI_Files.py` | Types MIME et TLP manuel des pièces jointes |

Toujours dérouler les étapes sur une instance de test d'abord, avec `TEST_LIMIT` et `DRY_RUN`, avant l'import en production.
