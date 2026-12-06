# Migration vers l'architecture "Projet" — MobiQube

**Date :** 30 novembre 2026  
**Version cible :** 0.2.0 (architecture projet)  
**Statut :** plan de migration (avant implémentation)  
**Objectif :** passer d'une logique « ouvrir un APK / un dossier » (cibles éphémères, données mélangées) à une logique **projet isolé** (comme Android Studio / JetBrains / VS Code), où un projet regroupe plusieurs cibles (APK + source + VCS) et conserve tout son historique.

---

## 1. Contexte et motivation

### 1.1 État actuel (as-is)

- La page **Home** expose 3 actions : `Open Folder`, `Open APK`, `Open Report`.
- Chaque ouverture **remplace** le contenu de l'onglet courant.
- Les **Findings** et **Activity** sont globaux : ils mélangent les résultats de tous les APK/projets ouverts historiquement (ex. `MSTG-Android-Java.apk` et `AndroGoat.apk` côte à côte).
- Aucun auto-import : un scan ne pousse pas ses trouvailles dans le store central.
- Pas de notion de « projet » : impossible de lier l'APK et son code source, ni de retrouver un historique propre.

### 1.2 Cible (to-be)

- La page **Home** devient un **gestionnaire de projets** :
  - Actions principales : **New Project**, **Open Project**, **Get from VCS**.
  - Menu **More actions ▾** : Import Report, Quick Scan, Demo Project.
- Un **projet** peut lier plusieurs **cibles** (APK, source code, dépôt VCS) analysées ensemble.
- **Isolation stricte** : quand un projet est ouvert, Findings / Activity / Rapports / Vues n'affichent que ce projet.
- **Traçabilité** : toute trouvaille remonte à son scan et à sa cible.

### 1.3 Décision architecturale clé

**Le projet devient la source de vérité.** L'onglet « Findings » global devient une **vue d'agrégation en lecture seule** de tous les projets. On abandonne l'écriture directe dans un store global unique.

> Alternative écartée : conserver le store global et ajouter un simple filtre `project_id`. Risque trop élevé de divergence entre deux sources de vérité.

---

## 2. Architecture cible

### 2.1 Entités

```
Project
├── Target[]        cibles liées (apk | source | vcs)
├── ScanRecord[]    historique des scans
├── Finding[]       trouvailles (fichier séparé)
├── ActivityEntry[] journal du projet (fichier séparé)
└── ReportRecord[]  rapports générés
```

### 2.2 Modèle de données final (avec corrections)

```python
@dataclass
class Target:
    id: str                     # "tgt-001"
    kind: str                   # "apk" | "source" | "vcs"
    path: str                   # chemin local
    label: str                  # nom affiché
    added_at: str               # UTC ISO 8601
    sha256: str | None = None   # détection de changement
    size: int | None = None     # détection de changement
    state: str = "ok"           # "ok" | "missing"
    metadata: dict = field(default_factory=dict)
    # vcs: {"url", "branch", "commit", "cloned_at"}

@dataclass
class ScanRecord:
    id: str                     # "scan-001"
    target_id: str
    engine: str                 # "project" | "sast" | "dast" | ...
    action: str                 # "scan" | "detect" | ...
    created_at: str             # UTC ISO 8601
    status: str                 # "success" | "failed" | "partial"
    summary: dict               # {"findings", "high", "warning", "info"}
    report_file: str            # "scans/scan-001.json" (référence cache)
    tool_version: str           # version MobiQube au moment du scan

@dataclass
class Finding:
    id: str                     # target_id + rule_id + path + line + signal
    scan_id: str
    target_id: str
    rule_id: str
    title: str
    severity: str               # high | warning | info | secure
    confidence: str             # high | medium | low
    path: str
    line: int | None
    state: str = "active"       # "active" | "superseded" | "fixed"
    message: str = ""
    remediation: str = ""
    owasp: dict = field(default_factory=dict)   # {"masvs": [...], "mastg": [...]}
    created_at: str

@dataclass
class ReportRecord:
    id: str                     # "report-001"
    scan_id: str | None
    format: str                 # pdf | html | xlsx | csv | json | md
    path: str                   # "reports/report-001.pdf"
    created_at: str

@dataclass
class Project:
    schema_version: int         # 1
    id: str                     # "androgtoat-a1b2c3"
    name: str
    description: str
    created_at: str
    updated_at: str
    targets: list[Target]
    scans: list[ScanRecord]
    reports: list[ReportRecord]
    findings_file: str = "findings.json"    # bulk séparé
    activity_file: str = "activity.json"    # bulk séparé
```

### 2.3 Organisation sur disque

```
workspace/
└── projects/
    └── <project-id>/
        ├── project.json        # métadonnées + index (léger)
        ├── findings.json       # trouvailles du projet
        ├── activity.json       # journal du projet
        ├── scans/
        │   ├── scan-001.json   # rapport brut (référence cache)
        │   └── scan-002.json
        └── reports/
            └── report-001.pdf
```

### 2.4 Corrections intégrées (les 10 points validés)

| # | Correction | Implémentation |
|---|-----------|----------------|
| 1 | Projet = source de vérité | Findings global = agrégation lecture seule |
| 2 | Fingerprint unique | `id = target_id + rule_id + path + line + signal` |
| 3 | Pas de doublon de cache | `ScanRecord.report_file` référence le cache existant |
| 4 | Schéma versionné | champ `schema_version` |
| 5 | Cible manquante | `sha256` + `size` + `state = missing` + Relink |
| 6 | Re-scan | `Finding.state = superseded` + `current_scan_id` par target |
| 7 | Écriture atomique | temp file + `os.replace` + lock single-writer |
| 8 | Gros fichiers | `findings.json` / `activity.json` séparés |
| 9 | Traçabilité VCS | `metadata = {url, branch, commit, cloned_at}` |
| 10 | Activity par projet | `project_id` + `activity.json` |

---

## 3. Impacts sur le code existant

### 3.1 Modules à créer

| Fichier | Rôle |
|---------|------|
| `src/mobiqube/projects.py` | Modèle `Project/Target/ScanRecord/Finding/ReportRecord` + `ProjectStore` (CRUD, lock, écriture atomique, migration) |
| `src/mobiqube/gui/new_project_dialog.py` | Dialogue New Project (nom + ajout cibles APK/Source/VCS) |
| `src/mobiqube/gui/open_project_dialog.py` | Liste/recherche des projets, chargement |
| `src/mobiqube/gui/vcs_dialog.py` | Dialogue Get from VCS (URL, branche, auth, destination, clone Git) |
| `src/mobiqube/gui/import_report_dialog.py` | Dialogue Import Report |
| `tests/test_projects.py` | Tests du modèle et du store |

### 3.2 Modules à modifier

| Fichier | Modification |
|---------|--------------|
| `src/mobiqube/gui/home_view.py` | Refonte complète : 3 boutons + More actions + liste des projets récents |
| `src/mobiqube/gui/main.py` | `self.current_project`, `set_current_project()`, isolation, association scans |
| `src/mobiqube/gui/findings_view.py` | Filtrer par projet courant ; vue globale = agrégation |
| `src/mobiqube/gui/activity.py` / `activity_view.py` | Entrées taguées `project_id`, filtrées par projet |
| `src/mobiqube/gui/project_view.py` | Écrire dans `ProjectStore.add_scan()` / `add_findings()` |
| `src/mobiqube/gui/sast_view.py` | Idem pour les scans MobSF |
| `src/mobiqube/gui/desktop_shell.py` | Afficher le projet actif dans le breadcrumb |
| `src/mobiqube/engines/findings.py` | `list()` agrège les projets ; conserver `add()` en compat |
| `src/mobiqube/engines/project.py` | `scan()` retourne aussi un `ScanRecord` normalisé |
| `src/mobiqube/config.py` | `workspace/projects` + helpers de chemins projet |
| `README.md`, `docs/` | Documenter le modèle projet |

### 3.3 CLI / MCP : nouveau moteur `projects`

Pour rester cohérent avec l'architecture (tout engine est exposé en CLI + MCP), proposer un engine `projects` :

| Action | Description |
|--------|-------------|
| `list` | Liste les projets (nom, cibles, vulns, date) |
| `get` | Détails d'un projet |
| `create` | Crée un projet avec des cibles |
| `add-target` | Ajoute une cible (apk/source/vcs) |
| `delete` | Supprime un projet |
| `summary` | Compteurs agrégés pour la Home |

Ainsi `mobiqube projects create --name X --target ...` et `projects_list` (MCP) fonctionnent sans code supplémentaire.

---

## 4. Migration des données existantes

### 4.1 Données actuelles

- Store `findings` global : `workspace/findings.*` (ou équivalent interne).
- Rapports : `workspace/reports/`.
- Scans MobSF en cache : cache interne du moteur `sast`.
- `ActivityLog` : global (fichier dans `workspace/logs`).

### 4.2 Stratégie de migration (idempotente, au premier lancement)

```
Au démarrage (si workspace/projects/ absent) :
  1. Lire le store findings global existant.
  2. Regrouper les findings par "target" (nom de fichier / chemin).
  3. Pour chaque target :
       - créer un projet auto-nommé "<target> (importé)"
       - créer une Target (kind déduit : .apk -> apk, sinon source)
       - importer les findings dans findings.json
  4. Déplacer/copier les rapports liés dans projects/<id>/reports/
  5. Écrire un marqueur "migrated_v1 = true" pour ne pas rejouer.
  6. Conserver l'ancien store en lecture seule (sauvegarde .bak).
```

- **Non destructif** : l'ancien store est sauvegardé (`*.bak`), jamais supprimé automatiquement.
- **Idempotent** : marqueur de migration dans `workspace/projects/.migrated`.
- **Rollback** : restaurer les `.bak` et supprimer `workspace/projects/`.

### 4.3 Compatibilité descendante

| Élément | Compatibilité |
|---------|---------------|
| `mobiqube project scan/detect/compare` (CLI) | **Inchangé** (engine `project` conservé) |
| `mobiqube findings add/list/report` | **Conservé** ; `list` agrège les projets |
| Anciens rapports JSON `Open Report` | **Remplacé** par `Import Report` (qui crée un projet) |
| Config TOML / env `MOBIQUBE_*` | **Inchangé** |
| MCP tools `<engine>_<action>` | **Inchangé** + nouveau `projects_*` |

---

### 4.4 Registre des findings dérivé des rapports

Le registre lit le dernier rapport réussi et exploitable pour chaque couple cible et moteur. Un rapport réussi sans résultat remplace le précédent pour ce couple. Les historiques conservent les rapports d’origine. Les nouveaux scans enregistrent leur date de lancement pour départager les résultats reçus dans le désordre. Les anciens scans utilisent leur date d’enregistrement et, à date égale, l’ordre de l’index du projet.

Les résultats automatiques déjà copiés dans `findings.json` restent sur disque. Le registre reconstruit ces résultats à partir du rapport sauvegardé quand la cible et le scan peuvent être vérifiés. Les anciennes entrées dont le rapport manque ou dont la provenance ne peut pas être vérifiée restent conservées et sont exclues de la vue courante. Si le dernier rapport est illisible ou incomplet, le registre utilise le rapport réussi et exploitable précédent du même couple, lorsqu’il existe.

Les entrées manuelles restent visibles et leur suppression demande une confirmation, y compris lorsqu’un ancien scan les avait marquées comme remplacées. Les projets créés par l’import externe conservent leurs entrées importées et leur provenance.

## 5. Phases de migration (mise en œuvre)

| Phase | Contenu | Fichiers principaux | Critère de validation |
|-------|---------|---------------------|-----------------------|
| **0** | Gel + commit de l'état actuel | — | working tree propre |
| **1** | Modèle `Project` + `ProjectStore` (corrections 2,4,5,7,8,9) + migrations | `projects.py`, `tests/test_projects.py` | tests CRUD + atomicité + migration |
| **2** | Refonte Home (3 actions + More actions + récents) | `home_view.py`, `main.py` | tests UI Home |
| **3** | Dialogues New Project / Open Project | `new_project_dialog.py`, `open_project_dialog.py` | création/ouverture projet |
| **4** | Get from VCS (clone Git + détection) | `vcs_dialog.py` | clone réel HTTPS/SSH + détection type |
| **5** | Isolation Findings/Activity par projet (corrections 1,6,10) | `findings_view.py`, `activity_view.py`, `engines/findings.py` | ouverture projet B ne montre pas A |
| **6** | More actions (Import Report, Quick Scan, Demo Project) | `home_view.py`, `main.py` | chaque action fonctionnelle |
| **7** | Engine `projects` (CLI + MCP) + docs | `engines/projects.py`, `registry.py`, docs | `mobiqube projects list` |
| **8** | Migration des données réelles + validation | `projects.py` (migration) | ancien workspace migré sans perte |

---

## 6. Risques et mitigation

| Risque | Impact | Mitigation |
|--------|--------|------------|
| Corruption `project.json` | Perte de métadonnées | Écriture atomique + lock + sauvegarde `.bak` |
| Divergence findings global/projet | Incohérence | Projet = source de vérité ; global en lecture seule |
| Fichiers cibles déplacés | Projet cassé | `sha256`/`size`, `state=missing`, Relink |
| Migration destructive | Perte de données | Non destructif + `.bak` + rollback documenté |
| Performance gros projets | Lenteur UI | `findings.json`/`activity.json` séparés, chargement paresseux |
| Régression CLI/MCP | Scripts cassés | Conserver engines existants + nouveaux `projects_*` |
| Auth PAT exposée | Fuite de secret | Token via `credentials.py`, URL éphémère + `remote set-url` nettoyage |

---

## 7. Critères d'acceptation (Definition of Done)

1. `ProjectStore` couvre create/get/list/update/delete + add_target/scan/findings/report.
2. Écritures atomiques et thread-safe (test de concurrence).
3. Migration d'un workspace legacy sans perte, idempotente, avec `.bak`.
4. Home affiche New/Open/Get-from-VCS + More actions (Import/Quick/Demo) + récents.
5. Un projet peut lier APK + Source simultanément.
6. Ouvrir un projet B n'affiche **aucune** donnée du projet A (Findings, Activity, Rapports).
7. `Get from VCS` clone un dépôt HTTPS et SSH, détecte le type et crée le projet.
8. Re-scan marque les anciens findings `superseded`, pas de doublons.
9. Cible déplacée → `state=missing` + Relink disponible.
10. `mobiqube projects list|get|create|add-target|delete|summary` opérationnels (CLI + MCP).
11. Tests verts : `pytest`, `ruff check src tests`.
12. Documentation mise à jour (README, docs projet, ce fichier).

---

## 8. Rollback

```
1. Fermer MobiQube.
2. Restaurer les sauvegardes *.bak des stores legacy.
3. Supprimer le dossier workspace/projects/.
4. Vérifier la présence de workspace/projects/.migrated et le supprimer.
5. Relancer l'ancienne version.
```

---

## 9. Planning indicatif

| Phase | Estimation |
|-------|-----------|
| 0–1 | Modèle + store + tests |
| 2 | Home refonte |
| 3 | Dialogues projet |
| 4 | VCS |
| 5 | Isolation |
| 6 | More actions |
| 7 | Engine CLI/MCP + docs |
| 8 | Migration + validation |

*Les estimations de durée seront affinées après la Phase 1.*

---

## 10. Décisions validées (30 nov. 2026)

| # | Décision | Choix retenu | Raison |
|---|----------|--------------|--------|
| 1 | Onglet "Findings" global | **Supprimé dans la vue Projet** | Évite toute confusion entre les vulnérabilités d'un audit précis et l'historique global. |
| 2 | Quick Scan | **Projet éphémère dans `workspace/.tmp/`** + bouton **Save as Project** | Réutilise le même pipeline (ProjectStore, vues, exports) sans maintenir deux logiques. |
| 3 | Demo Project | **Basé sur `examples/local/dirna`** | Déjà présent, fonctionne hors-ligne, n'alourdit pas le package avec un APK tiers. |
| 4 | Import Report | **Créer un nouveau projet à la volée depuis Home** (ou rattacher au projet ouvert) | Garantit l'isolation immédiate des données importées. |
| 5 | Version cible | **Bump `pyproject.toml` à 0.2.0 dès la Phase 1** | Reflète le changement majeur d'architecture (`schema_version = 1`). |

### Conséquences sur le plan

- **Décision 1** : `findings_view.py` n'affiche que les findings du projet courant. La vue globale « All Findings » est retirée ; l'engine `findings` conserve `list()` (agrégation pour CLI/MCP) mais le GUI ne l'utilise plus comme vue principale.
- **Décision 2** : `ProjectStore.create(..., ephemeral=True)` écrit sous `workspace/.tmp/<id>/` ; action `promote()` (Save as Project) déplace le dossier vers `workspace/projects/`.
- **Décision 3** : `Demo Project` copie/référence `examples/local/dirna` et crée un projet `demo-dirna`.
- **Décision 4** : `Import Report` crée un projet `import-<nom-du-fichier>` (ou rattache au projet courant s'il y en a un).
- **Décision 5** : `pyproject.toml` → `version = "0.2.0"` et `__init__.__version__` aligné dès la Phase 1.

---

## 11. Statut d'implémentation

| Phase | Contenu | Statut |
|-------|---------|--------|
| 0 | Gel + commit de l'état initial | ✅ |
| 1 | Modèle `Project` + `ProjectStore` + tests (14 tests) | ✅ |
| 2 | Refonte Home : New Project / Open Project / Get from VCS + More actions + récents | ✅ |
| 3 | Dialogues New Project / Open Project | ✅ |
| 4 | Get from VCS : clone Git HTTPS/SSH, refs, token via `GIT_ASKPASS`, détection | ✅ |
| 6 | More actions : Import Report, Quick Scan (projet éphémère + Save), Demo Project | ✅ |
| 5 | Isolation Findings / Activity par projet | ✅ |
| 7 | Engine `projects` (CLI + MCP) + documentation utilisateur | ⏳ |
| 8 | Migration des données réelles + validation | ⏳ (migration legacy déjà codée et testée, exécutée au premier lancement) |

### Ce qui est en place (0.2.0)

- `src/mobiqube/projects.py` : modèle, store atomique, migration legacy idempotente.
- `src/mobiqube/vcs.py` : `validate_url`, `list_refs`, `clone` sans shell, token jamais journalisé.
- `src/mobiqube/gui/home_view.py` : lanceur de projets + liste des récents + menu contextuel
  (Save as Project, Reveal, Delete).
- `src/mobiqube/gui/new_project_dialog.py`, `open_project_dialog.py`,
  `vcs_dialog.py`, `import_report_dialog.py`.
- `src/mobiqube/gui/main.py` : `current_project`, `open_project`, liens de cibles,
  import de rapport, Quick Scan, Demo, promotion et suppression.
- `config.checkouts_dir` (`workspace/checkouts`) pour les dépôts clonés.
- Les ouvertures historiques (`load_source_folder`, `load_app`, glisser-déposer)
  créent ou enrichissent désormais un projet : un APK rejoint le projet de son
  code source, une deuxième cible du même type ouvre un nouveau projet.
- `findings_view.py` ne lit plus que `ProjectStore.list_findings(project.id)` :
  ajout, suppression et génération de rapport écrivent aussi dans le projet.
- `activity.py` affiche l'activité du projet courant quand un projet est ouvert
  (et le journal global sinon) ; chaque tâche lancée via `submit()` est écrite
  dans `activity.json` du projet avec sa sortie, ses paramètres et son statut.
- Les scans SAST (`import_scan_findings`) et Source Scan (`record_source_scan`)
  enregistrent leur rapport, leurs findings et une entrée d'activité dans le
  projet ; un même hash SAST n'est enregistré qu'une seule fois.

### Reste à faire

- Exposer le moteur `projects` en CLI et MCP.

---

*Ce document est la référence de migration. Toute implémentation doit s'y conformer et mettre à jour la section « Décisions » au fur et à mesure.*
