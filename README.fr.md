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
| Indicateurs au statut Expired | Indicateurs révoqués | mêmes scripts, option `--expired` |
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

- **Auteur :** la première source (la plus ancienne) de chaque indicateur (`AUTHOR_NAME` s'il n'en a pas). `AUTHOR_NAME` pour tous les autres objets, sauf les attack patterns (envoyés sans auteur, ils gardent celui de MITRE).
- **TLP :** le TLP le plus restrictif des sources, sauf si l'objet a un attribut TLP, qui l'emporte. Pour les vulnérabilités, c'est le plus restrictif des deux qui est retenu. `TLP:AMBER+STRICT` est géré.
- **Labels :** les tags ThreatQ, et les attributs listés dans `LABEL_ATTRIBUTES` (`préfixe:valeur`).
- **Données telles quelles :** les valeurs ThreatQ sont migrées sans nettoyage ni normalisation (hors renommages listés dans `ADVERSARY_RENAME` et `COUNTRY_RENAME`).

## Organisation du dépôt

```
TQtoOCTI/
├── README.md                     page d'accueil (anglais)
├── README.fr.md                  cette page (français)
├── .gitignore                    fichiers jamais publiés : JSON/, OUTPUTS/, exports SQL, cache Python
├── config.py                     configuration, livrée avec des CHANGEME à remplacer (voir Configuration)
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

**Les deux machines :** un dossier `JSON` à côté des scripts, créé par les scripts d'extraction s'il n'existe pas. Sur la machine d'ingestion, y copier les fichiers produits par l'extraction. Chaque machine a aussi besoin de son propre `config.py` rempli, à côté des scripts (voir [Configuration](#configuration)). `python3 <script>.py --help` répond sans `config.py` et sans PyMySQL ni pycti : pratique pour vérifier une nouvelle machine.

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
- Étape 1 : dans le bloc `DB` de `config.py` : `host` = `127.0.0.1`, `port` = `3306`, `user` = `root`, `password` et `database` comme ci-dessus.
- Les étapes 2, 4 et 6 tournent sur cette machine. Elle peut aussi être la machine d'ingestion.
- Étape 9 : `FILES_DIR` dans `config.py` = chemin complet de la copie du dossier de stockage des pièces jointes.
- À la fin de la migration, supprimer la copie : `docker rm -f phpmyadmin mariadb`, `docker volume rm tq_mariadb`, `docker network rm tq`, et le fichier d'export.

## Avant de commencer : l'instance OpenCTI

| Pré-requis | Obligatoire | Pourquoi |
|---|---|---|
| **Connecteur MITRE ATT&CK** exécuté entièrement | **Oui**, avant l'étape 5 | Les attack patterns sont envoyés comme objets minimaux (nom + ID MITRE). Ils fusionnent avec les techniques MITRE déjà présentes dans OpenCTI, qui gardent leur description et leur auteur. Sans elles, l'import crée des attack patterns sans description, et le contrôle des attack patterns les signale tous en `NOT_FOUND` |
| **Connecteur CVE** (NVD) exécuté | Conseillé, avant l'étape 5, si les vulnérabilités sont migrées | Les CVE ne portent que des labels, des références externes et un TLP. Elles fusionnent par leur nom avec la CVE déjà présente. Sans ce connecteur, les CVE sont créées avec ce seul contenu, jusqu'à ce que le connecteur CVE les complète |
| Un utilisateur dédié et son token d'API | Oui | Utilisateur technique pour l'ingestion (groupe Connectors, rôle Connector) |
| Un `CONNECTOR_ID` | Oui | Un UUID unique : `python3 -c "import uuid; print(uuid.uuid4())"`, renseigné une seule fois dans `config.py` |

Le contrôle des attack patterns de l'étape 5 confirme le premier pré-requis : sa première ligne donne le nombre d'attack patterns trouvés dans OpenCTI, qui ne doit pas être 0.

> Non vérifié : la façon dont OpenCTI fusionne une CVE existante avec la CVE envoyée par les scripts (marquage, auteur, niveau de confiance). À tester sur une instance de test avant l'import en production.

## Configuration

Tous les réglages sont dans un seul fichier, `config.py`, lu par les cinq scripts. Les options de lancement (essai à blanc, import, reprise, limite de test...) se passent en ligne de commande : rien à modifier dans les scripts entre deux lancements.

### Le fichier config.py (une seule fois)

`config.py` est livré avec `CHANGEME` partout. Remplacer chaque `CHANGEME` :

| Variable | Utilisée par | Rôle |
|---|---|---|
| `DB` | `TQtoJSON_*.py` | Accès à la base : `host`, `port`, `user`, `password`, `database` |
| `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` | `JSONtoOCTI_*.py` | Connexion à OpenCTI (voir [Avant de commencer](#avant-de-commencer--linstance-opencti)) |
| `OPENCTI_SSL_VERIFY` | `JSONtoOCTI_*.py` | `True` (valeur livrée) : le certificat d'OpenCTI est vérifié. `False` : non vérifié, pour une instance avec un certificat auto-signé ou interne. Le script affiche alors une ligne `[WARNING]` à la connexion |
| `AUTHOR_NAME` | `JSONtoOCTI_*.py` | Nom de l'organisation : auteur des objets (indicateurs : seulement ceux sans source ThreatQ) et nom du connecteur dans OpenCTI (`<AUTHOR_NAME> ThreatQ Import`) |
| `FILE_PREFIX` | tous | Préfixe des fichiers JSON Lines et CSV : `<PREFIX>_<type>.jsonl` |
| `JSON_DIR` | tous | Dossier des fichiers JSON Lines (`JSON`) |
| `OUTPUT_DIR`, `LOG_TO_FILE` | tous | Dossier des logs et du rapport CSV (`OUTPUTS`), créé s'il n'existe pas. `LOG_TO_FILE = False` : pas de fichier de log |
| `FILES_DIR` | `JSONtoOCTI_Files.py` | Chemin complet de la copie du dossier de stockage des pièces jointes ThreatQ (voir l'[étape 9](#9-ingérer-les-pièces-jointes)) |
| `SOURCE_FILTER` | `TQtoJSON_*.py` | Filtre de source par type (code `object_definitions`) : un type listé n'exporte que les objets qui ont l'une de ces sources ThreatQ, avec le seul contenu de ces sources. Clé `"indicator"` : `TQtoJSON_Indicators.py`, autres clés (par exemple `"vulnerability"`) : `TQtoJSON_Objects.py`. `{}` (valeur livrée) = pas de filtre. Exemple : `{"vulnerability": ["<nom de la source>"]}` |
| `ADVERSARY_RENAME`, `COUNTRY_RENAME` | `JSONtoOCTI_*.py` | Noms écrits de plusieurs façons : `{"nom ThreatQ": "nom conservé"}` |
| `DRY_RUN` | `JSONtoOCTI_*.py` | Mode des lancements, normalement défini ici. `True` (valeur livrée) : essai à blanc, rien n'est envoyé. `False` : import réel. `--import` et `--dry-run` le remplacent le temps d'un lancement, sans modifier `config.py` |
| `BATCH_SIZE` | `JSONtoOCTI_Indicators.py`, `JSONtoOCTI_Objects.py` | Nombre par défaut d'objets STIX distincts par bundle (`1000`) : un objet répété dans un lot, comme l'auteur, ne compte qu'une fois. Le baisser (par exemple à `750`) si les erreurs `504` reviennent souvent, ou utiliser `--batch-size` |
| `CHECK_SIZE`, `CHECK_HASH` | `JSONtoOCTI_Files.py` | Contrôles de taille et de hash des pièces jointes (`True`) |

Un script lancé sans `config.py` dans son dossier s'arrête avec `[STOP] config.py not found: put it in the scripts folder, then fill it in (see the README)`.

> **Ne jamais publier un `config.py` rempli** : une fois rempli, il contient le mot de passe de la base et le token OpenCTI. La version du dépôt garde `CHANGEME` partout. `config.py` fait partie du dépôt, le `.gitignore` ne le protège donc pas : avant un commit ou un dépôt de fichiers, vérifier que ce n'est pas votre copie remplie qui part. Avec Git, `git update-index --skip-worktree config.py` fait ignorer à Git vos modifications locales de ce fichier. Le `.gitignore` exclut `JSON/`, `OUTPUTS/` et les exports SQL. Les scripts ne créent pas de dossier `__pycache__/` (`sys.dont_write_bytecode = True`) : aucune copie compilée de `config.py` n'est écrite sur le disque. `__pycache__/` reste dans le `.gitignore` par sécurité. Dans le dépôt, `SOURCE_FILTER` reste à `{}` et les listes propres à un client dans les scripts (`LABEL_ATTRIBUTES`...) restent génériques.

### Les options de lancement

`python3 <script>.py --help` liste les options de chaque script. Il répond tout de suite, même sans `config.py`.

| Script | Option | Rôle |
|---|---|---|
| `TQtoJSON_Indicators.py` | `--expired` | Indicateurs Expired uniquement, vers `<PREFIX>_indicators_expired.jsonl` (par défaut : les non révoqués, vers `<PREFIX>_indicators.jsonl`) |
| | `--test-limit N` | Les N premiers indicateurs seulement (test) |
| `TQtoJSON_Objects.py` | `--dry-run` | Plan seul (types, tables trouvées, volumes), rien n'est exporté |
| | `--test-limit N` | Les N premiers objets de chaque type seulement (test) |
| | `--only CODE ...` | Ces types seulement (codes `object_definitions` affichés dans le plan) |
| `JSONtoOCTI_Indicators.py` | `--dry-run` / `--import` | Remplace `DRY_RUN` de `config.py` pour ce lancement : essai à blanc / import réel. Sans l'une de ces options, `DRY_RUN` s'applique (`True` à la livraison : essai à blanc) |
| | `--expired` | Lit `<PREFIX>_indicators_expired.jsonl` (importés comme révoqués) |
| | `--start-line N` | Reprise d'un lancement arrêté avant la fin (N : voir l'étape) |
| | `--batch-size N` | Objets par bundle (par défaut : `BATCH_SIZE` de `config.py`) |
| `JSONtoOCTI_Objects.py` | `--dry-run` / `--import` | Remplace `DRY_RUN` de `config.py` pour ce lancement : essai à blanc / import réel. Sans l'une de ces options, `DRY_RUN` s'applique (`True` à la livraison : essai à blanc). Le rapport CSV de l'étape 5 est écrit dans les deux modes |
| | `--only TYPE ...` | Ces types seulement : `organizations intrusion_sets attack_patterns malwares yara incidents vulnerabilities reports` |
| | `--start-line N` | Reprise d'un lancement arrêté avant la fin (N : voir l'étape 5), s'applique au premier type traité |
| | `--test-limit N` | Les N premières lignes de chaque type seulement (test) |
| | `--with-expired` | Relie aussi les reports aux indicateurs expirés (étape 8) : lit les deux fichiers d'indicateurs pour retrouver leurs ID, n'envoie que les reports, jamais d'indicateur |
| | `--batch-size N` | Objets par bundle (par défaut : `BATCH_SIZE` de `config.py`) |
| | `--no-ap-check` | Saute le contrôle des attack patterns (voir l'[étape 5](#5-ingérer-les-autres-objets)) |
| `JSONtoOCTI_Files.py` | `--dry-run` / `--import` | Remplace `DRY_RUN` de `config.py` pour ce lancement : essai à blanc / import réel. Sans l'une de ces options, `DRY_RUN` s'applique (`True` à la livraison : essai à blanc) |
| | `--start-line N` | Reprise d'un lancement arrêté avant la fin (N : voir l'étape) |
| | `--no-check-size`, `--no-check-hash` | Saute le contrôle de taille / de hash des fichiers |

### Les réglages qui restent dans les scripts

Ils font partie de la logique de migration et ne changent que pour adapter les scripts à une autre base ThreatQ (voir [Réutiliser les scripts](#réutiliser-les-scripts-pour-une-autre-migration)) :

- `TQtoJSON_Objects.py` : `EXCLUDE`, `FILE_NAMES`.
- `JSONtoOCTI_*.py` : `LABEL_ATTRIBUTES` (liste différente dans `JSONtoOCTI_Indicators.py`), `PROGRESS_EVERY` (une ligne de progression toutes les N lignes).
- `JSONtoOCTI_Indicators.py` : `STATUS_POLICY`, `import_tags`, réglages du score et de la confiance, `REPEAT_EXAMPLES` (voir [Logs](#logs)).
- `JSONtoOCTI_Objects.py` : `MITRE_AUTHOR`, `AP_LOG_TOP`, `PYCTI_LOG_LEVEL` (`"warning"` par défaut, `"info"` pour afficher les lignes de log de pycti).
- `JSONtoOCTI_Files.py` : `REPORT_NAME_FIELD`, `TLP_OVERRIDE`, `CONTENT_TYPES`, `NO_TRIGGER_IMPORT`.

## Étapes de la migration

Ordre général : indicateurs non révoqués, puis autres objets, puis indicateurs expirés, puis mise à jour des reports. Les fichiers (étape 9) sont indépendants des autres étapes d'ingestion.

Chaque lancement écrit toute sa sortie terminal dans `OUTPUTS/` (voir [Logs](#logs)) : inutile de rediriger la sortie.

Avant l'étape 1, créer et remplir `config.py` (voir [Configuration](#configuration)). Les scripts `JSONtoOCTI_*.py` tournent en essai à blanc par défaut : l'import réel demande `--import`.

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

Soit travailler directement sur la base ThreatQ, soit charger un export SQL de la base dans une instance MariaDB (10.5 ou plus) : voir [Facultatif : travailler sans accès à la base ThreatQ](#facultatif--travailler-sans-accès-à-la-base-threatq). Renseigner le bloc `DB` de `config.py` : `host`, `port`, `user`, `password` et `database`.

### 2. Extraire les indicateurs non révoqués

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py
```

- Premier lancement conseillé sur une nouvelle machine : `PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py --test-limit 50` (quelques secondes, valide Python, PyMySQL, `config.py` et l'accès à la base).
- Export complet : la commande ci-dessus, sans option. `SOURCE_FILTER` de `config.py` sans clé `"indicator"` (sauf si seules certaines sources sont migrées : `{"indicator": ["<nom de la source>"]}`).
- Fichier produit : `JSON/<PREFIX>_indicators.jsonl`.
- **Contrôle :** `Check: OK` et `Scope check: OK` à la fin de la sortie, et aucune ligne `[WARNING]` ou `[ERROR]`.
- **Erreurs de lecture :** un indicateur illisible n'arrête pas le script. Il est journalisé (`[ERROR] indicator <id>: skipped ...`), l'export continue, et le bilan liste les id ThreatQ ignorés sur la ligne `[ERROR] N indicators skipped, ThreatQ ids: ...` (`Check` affiche alors `MISMATCH`). Un champ illisible est signalé par une ligne `[WARNING]` et laissé vide. Dans les deux cas, conserver le fichier de log du lancement pour analyse.

### 3. Ingérer les indicateurs non révoqués

```bash
python3 JSONtoOCTI_Indicators.py            # essai à blanc
python3 JSONtoOCTI_Indicators.py --import   # import
```

- Lit `JSON/<PREFIX>_indicators.jsonl`.
- **Essai à blanc d'abord** (par défaut, `DRY_RUN = True` dans `config.py`) : aucune connexion à OpenCTI, rien n'est envoyé. La sortie affiche `Mode DRY_RUN (nothing sent): JSON/<PREFIX>_indicators.jsonl`, et le bilan donne `N bundles ready (not sent). Objects by type ...`. Puis relancer avec `--import`.
- **Contrôle :** le bilan affiche `N bundles sent. Objects sent by type ...`, puis une ligne par type (indicateurs, observables, relations, auteurs...). Un objet présent dans plusieurs bundles (auteur, intrusion set ou pays partagé par beaucoup d'indicateurs) est compté dans chacun.
- **Reprise d'un lancement arrêté avant la fin :** `python3 JSONtoOCTI_Indicators.py --import --start-line N`, N = avant-dernier `Line N` affiché.

### 4. Extraire les autres objets

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Objects.py
```

- Export complet : la commande ci-dessus, sans option. `--dry-run` affiche seulement le plan (types, tables trouvées, volumes), `--test-limit N` exporte les N premiers objets de chaque type (test).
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
- **Vulnérabilités :** sans filtre, toutes les vulnérabilités sont exportées avec le contenu de toutes leurs sources (NVD...). Pour les restreindre : `SOURCE_FILTER = {"vulnerability": ["<nom de la source>"]}` dans `config.py`. Seules les vulnérabilités qui ont cette source sont exportées, avec uniquement les valeurs d'attributs et les descriptions de cette source. La sortie affiche alors `Source filter vulnerability: <nom> (id <id>)`, et la ligne du plan se termine par `| only sources: <nom>`. Un nom absent de la table `sources` de ThreatQ arrête le script (`[STOP] SOURCE_FILTER ...: sources not found in the sources table`). Pour ne pas exporter les vulnérabilités, ajouter `"vulnerability"` à `EXCLUDE` dans `TQtoJSON_Objects.py`.
- **Contrôle :** `OK` pour chaque type dans la section `Global summary`, et aucune ligne `[WARNING]` ou `[ERROR]`.
- **Erreurs de lecture :** même fonctionnement qu'à l'étape 2 (`[ERROR] <type> <id>: object skipped ...`, id ThreatQ listés sur la ligne `[ERROR] N objects skipped, ThreatQ ids: ...` de chaque type).
- **Relancer certains types seulement :** `--only <code> ...` avec les codes `object_definitions` affichés dans le plan (par exemple `--only adversary`).

### 5. Ingérer les autres objets

Pré-requis : étape 3 terminée (les reports référencent les indicateurs déjà présents dans OpenCTI) et [connecteur MITRE ATT&CK](#avant-de-commencer--linstance-opencti) exécuté.

```bash
python3 JSONtoOCTI_Objects.py            # essai à blanc et contrôle des attack patterns
python3 JSONtoOCTI_Objects.py --import   # import
```

Aucune autre option nécessaire : tous les types, contrôle des attack patterns actif, reports reliés aux seuls indicateurs non révoqués.

Types envoyés dans cet ordre : organizations, intrusion_sets, attack_patterns, malwares, yara, incidents, vulnerabilities, reports. Un fichier absent est ignoré avec un avertissement (`[WARNING] JSON/<PREFIX>_<type>.jsonl not found: <type> skipped ...`), sauf pour un type listé dans `--only`, qui arrête le script.

**5a. Essai à blanc et contrôle des attack patterns (avant le premier import)**

Lancer d'abord en essai à blanc : `python3 JSONtoOCTI_Objects.py`. Rien n'est envoyé, mais le script se connecte à OpenCTI **en lecture seule** pour le contrôle des attack patterns : `OPENCTI_URL` et `OPENCTI_TOKEN` doivent être renseignés dans `config.py`.

Chaque attack pattern ThreatQ est recherché dans OpenCTI par l'ID STIX que l'import enverra (calculé à partir de son ID MITRE) :

```
=== attack pattern check (read-only): N attack patterns in OpenCTI, M revoked
Attack pattern check (status, attack patterns, links to events):
  NOT_FOUND ...
Authors of the attack patterns found in OpenCTI: The MITRE Corporation N
[WARNING] NOT_FOUND: ... attack patterns, ... events, not in OpenCTI, the import creates a new attack pattern. Most linked:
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
- `MITRE_AUTHOR = ""` dans `JSONtoOCTI_Objects.py` désactive le contrôle de l'auteur (instance où plusieurs connecteurs créent des attack patterns). `--no-ap-check` saute tout le contrôle.
- `AP_LOG_TOP` (dans `JSONtoOCTI_Objects.py`) fixe le nombre d'attack patterns affichés par statut (`0` = tableau seul). Ils sont tous dans le CSV : voir [Le dossier OUTPUTS](#le-dossier-outputs--logs-et-rapport).
- Contrôler aussi le bilan : une ligne `vulnerabilities with TLP <TLP>: N` par TLP, et la ligne `attack pattern check: ...` (ou `all linked`).

**5b. Import**

Puis `python3 JSONtoOCTI_Objects.py --import`. Le contrôle est refait avant tout envoi.

- À cette étape, les reports ne référencent que les indicateurs non révoqués (les liens vers des indicateurs expirés sont comptés, pas créés : voir l'étape 8).
- Noter la ligne `N indicators linked to the reports, M found` du log : elle sera comparée à l'étape 8.
- Le bilan donne le nombre de bundles et les objets envoyés par type (`... STIX objects sent in N bundles. Objects by type ...`), l'auteur étant compté une fois par bundle.
- **Reprise d'un lancement arrêté avant la fin :** `python3 JSONtoOCTI_Objects.py --import --only <type en cours> <types suivants> --start-line N`, N = avant-dernier `Line N` affiché (`--start-line` ne s'applique qu'au premier type listé). Exemple : `--import --only vulnerabilities reports --start-line 12000`.

### 6. Extraire les indicateurs expirés

```bash
PYTHONIOENCODING=utf-8 python3 TQtoJSON_Indicators.py --expired
```

- Fichier produit : `JSON/<PREFIX>_indicators_expired.jsonl`.
- **Contrôle :** `Check: OK` et `Scope check: OK` à la fin de la sortie, et aucune ligne `[WARNING]` ou `[ERROR]` (voir l'étape 2).

### 7. Ingérer les indicateurs expirés

```bash
python3 JSONtoOCTI_Indicators.py --import --expired
```

- Lit `JSON/<PREFIX>_indicators_expired.jsonl`. Un essai à blanc est possible avant, comme à l'étape 3 : `python3 JSONtoOCTI_Indicators.py --expired`.
- Reprise d'un lancement arrêté avant la fin : ajouter `--start-line N`, comme à l'étape 3.
- Les indicateurs sont importés comme révoqués.

### 8. Mettre à jour les reports

Relie les reports aux indicateurs expirés. Pré-requis : étape 7 terminée.

```bash
python3 JSONtoOCTI_Objects.py --import --only reports --with-expired
```

**Aucun indicateur n'est renvoyé à cette étape.** `JSONtoOCTI_Objects.py` n'envoie jamais d'indicateurs : il lit les fichiers d'indicateurs uniquement pour retrouver les ID STIX des indicateurs liés à chaque report. Déroulé :

1. Le script relève les id ThreatQ des indicateurs liés aux reports.
2. `--with-expired` lui fait chercher ces id dans les deux fichiers, `<PREFIX>_indicators.jsonl` et `<PREFIX>_indicators_expired.jsonl`, et recalculer leur ID STIX à partir du pattern, comme `JSONtoOCTI_Indicators.py`.
3. `--only reports` n'envoie que les reports, chacun avec la liste complète de ses objets liés (indicateurs non révoqués et expirés, attack patterns, intrusion sets, malwares, CVE).

Les deux fichiers sont lus pour que chaque report parte avec sa liste complète : un report envoyé avec ses seuls indicateurs expirés risquerait de perdre ses autres liens. Les ID sont déterministes : les reports existants sont mis à jour, aucun doublon n'est créé.

- **Contrôle dans le log :**
  - `N indicators linked to the reports, M found` : M plus élevé qu'à l'étape 5
  - `links report -> indicator missing from INDICATOR_FILES ...` : nettement plus bas qu'à l'étape 5 (un reste est normal : types d'indicateurs non gérés par l'ingestion)
- **Contrôle dans OpenCTI :** ouvrir un report lié à un indicateur expiré, l'indicateur révoqué doit apparaître dans son contenu.
- Rien à remettre ensuite : les options ne valent que pour ce lancement.

### 9. Ingérer les pièces jointes

```bash
python3 JSONtoOCTI_Files.py            # essai à blanc : fichiers vérifiés
python3 JSONtoOCTI_Files.py --import   # import
```

Pré-requis : une copie du dossier de stockage des pièces jointes de ThreatQ sur la machine d'ingestion, en gardant ses sous-dossiers (par exemple `5/c/62c3ce0f08db7de4f2441cc67b68b1`). Cette étape ne dépend pas des autres étapes d'ingestion.

Pour trouver le dossier de stockage sur le serveur ThreatQ (lecture seule) :

```bash
sudo find / -path "*5/c/62c3ce0f08db7de4f2441cc67b68b1*" 2>/dev/null
```

Le dossier de stockage correspond à tout ce qui précède `5/c/...` dans le résultat.

Réglages :

- `FILES_DIR` dans `config.py` : chemin complet de la copie sur la machine qui lance le script (`~` n'est pas accepté). Il est ajouté devant le chemin relatif (`path`) de chaque fichier : `FILES_DIR = "/var/log/threatq"` donne `/var/log/threatq/5/c/62c3ce0f08db7de4f2441cc67b68b1`. Tant qu'il vaut `CHANGEME`, le script s'arrête avec `[STOP] FILES_DIR not found: CHANGEME ...`.
- `CHECK_SIZE = True` et `CHECK_HASH = True` dans `config.py` (valeurs livrées). `--no-check-size` ou `--no-check-hash` saute un contrôle pour un lancement.
- Facultatif, dans `JSONtoOCTI_Files.py` : `REPORT_NAME_FIELD` (`"title"` par défaut), `TLP_OVERRIDE` (`{}` par défaut, par exemple `{2: "AMBER"}`), `NO_TRIGGER_IMPORT` (`True` par défaut).

Premier lancement en essai à blanc (`python3 JSONtoOCTI_Files.py`, rien n'est envoyé) : vérifie que chaque fichier est présent et intact (taille et hash).

- **Contrôle :**
  - `N files checked and ready (not sent)`, N = nombre de lignes de `<PREFIX>_files.jsonl`
  - `0 files not found on disk` et `0 files rejected by the integrity check`

Puis `python3 JSONtoOCTI_Files.py --import` pour l'import réel : un report par fichier, le fichier attaché sous son nom d'origine.

- **Contrôle :** `N files attached to their report` dans la sortie, puis rechercher le titre du report dans OpenCTI : le fichier doit être attaché sous son nom d'origine.
- **Reprise d'un lancement arrêté avant la fin :** `python3 JSONtoOCTI_Files.py --import --start-line N`, N = dernier `Line N` affiché.

## Le dossier OUTPUTS : logs et rapport

`OUTPUTS/` (`OUTPUT_DIR`) est créé par les scripts s'il n'existe pas. Il contient le log de chaque lancement et le rapport CSV de l'étape 5.

### Logs

Chaque lancement de chaque script écrit toute sa sortie terminal (messages, avertissements, erreurs, erreurs Python) dans un nouveau fichier, tout en continuant à l'afficher :

```
OUTPUTS/<nom du script>_<AAAAMMJJ_HHMMSS>.log      par exemple OUTPUTS/TQtoJSON_Objects_20261124_091503.log
```

- Un fichier par lancement, nommé d'après le script et sa date et heure de démarrage (horloge de la machine) : un nouveau lancement n'écrase jamais un log précédent.
- La première ligne de la sortie donne le chemin du fichier : `[INFO] Log file: OUTPUTS/...`.
- Toutes les lignes ont le même format : heure, étiquette, message, par exemple `14:02:31  [INFO] Line 120000 / 2400000 (850 lines/s, ~45 min left)`. Les étiquettes sont `[INFO]`, `[WARNING]` (à regarder, le lancement continue), `[ERROR]` (une ligne ou un objet ignoré) et `[STOP]` (le script s'arrête). Pour lister ce qui demande un coup d'œil : `grep -E "WARNING|ERROR|STOP" OUTPUTS/<fichier de log>`.
- Les lignes de progression donnent le débit et le temps restant estimé, calculés depuis le début du lancement (une estimation : elle varie avec la charge d'OpenCTI).
- Messages répétés de `JSONtoOCTI_Indicators.py` (`Unsupported type`, `Attribute ignored`) : seuls les 5 premiers de chaque sorte sont affichés (`REPEAT_EXAMPLES`), le bilan donne le total par sorte sous `Repeated messages`.
- Le fichier est écrit ligne par ligne : si le script s'arrête avant la fin, il contient tout ce qui a été affiché jusque-là.
- `LOG_TO_FILE = False` dans `config.py` le désactive.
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
| `[STOP] config.py not found` | `config.py` est absent du dossier des scripts, ou le script est lancé depuis un autre dossier : le lancer depuis le dossier du projet, à côté de `config.py` (voir [Configuration](#configuration)) |
| `error: unrecognized arguments: ...` | Option inconnue de ce script : vérifier avec `python3 <script>.py --help` |
| `UnicodeDecodeError` pendant l'extraction | Géré depuis le transfert des textes en hexadécimal. Si l'erreur apparaît quand même, l'objet est ignoré et listé sur la ligne `[ERROR] ... skipped, ThreatQ ids: ...` : transmettre la sortie complète pour analyse |
| `[STOP] Missing columns: ...` | Le schéma ThreatQ diffère de celui attendu : les requêtes doivent être adaptées |
| `Check: MISMATCH` | Objets ignorés (voir la ligne `[ERROR] ... skipped`) ou base modifiée pendant l'export |
| `[STOP] SOURCE_FILTER in config.py must be a dictionary` | `SOURCE_FILTER` est écrit comme une liste : une clé par type, par exemple `{"indicator": ["<nom de la source>"]}` |
| `SSLError`, `CERTIFICATE_VERIFY_FAILED` | Le certificat d'OpenCTI est auto-signé ou émis par une autorité interne : `OPENCTI_SSL_VERIFY = False` dans `config.py` |
| `[WARNING] Sending failed (attempt x/8) ... -> retrying in N s` | OpenCTI surchargé (504) ou coupure réseau : le script réessaie seul. Après 8 tentatives, reprendre avec `--start-line` (voir l'étape) |
| `[STOP] OpenCTI connection failed, needed by the attack pattern check` | L'essai à blanc avec contrôle des attack patterns a besoin de `OPENCTI_URL` et `OPENCTI_TOKEN`. Les renseigner dans `config.py`, ou lancer avec `--no-ap-check` |
| `[STOP] FILES_DIR not found: ...` | `FILES_DIR` de `config.py` non renseigné ou faux : chemin complet de la copie du dossier de stockage des pièces jointes (voir l'étape 9) |
| `No module named pip` | Installer le paquet système `python3-pip` |

## Réutiliser les scripts pour une autre migration

Les scripts sont livrés génériques : `config.py` contient `CHANGEME` pour la connexion, la base et les préfixes, aucun renommage et aucun filtre de source. Pour les adapter à une base ThreatQ :

| Variable | Fichier | À adapter |
|---|---|---|
| `DB["database"]` | `config.py` | Nom de la base ThreatQ |
| `FILE_PREFIX` | `config.py` | Préfixe des fichiers, utilisé par tous les scripts |
| `AUTHOR_NAME` | `config.py` | Auteur des objets et nom du connecteur |
| `SOURCE_FILTER` | `config.py` | Sources à conserver, par type (par exemple la source des vulnérabilités enrichies par le client) |
| `EXCLUDE`, `FILE_NAMES` | `TQtoJSON_Objects.py` | Types d'objets à migrer et noms des fichiers |
| `LABEL_ATTRIBUTES` | `JSONtoOCTI_*.py` | Attributs ThreatQ transformés en labels, y compris les attributs propres au client |
| `ADVERSARY_RENAME`, `COUNTRY_RENAME` | `config.py` | Renommages des noms écrits de plusieurs façons |
| `STATUS_POLICY` | `JSONtoOCTI_Indicators.py` | Traitement de chaque statut d'indicateur ThreatQ |
| `CONTENT_TYPES`, `TLP_OVERRIDE` | `JSONtoOCTI_Files.py` | Types MIME et TLP manuel des pièces jointes |

Toujours dérouler les étapes sur une instance de test d'abord, avec `--test-limit` et l'essai à blanc, avant l'import en production.
