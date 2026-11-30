# MobiQube — Analyse complète des fonctionnalités, configuration et UI/UX

**Date :** 30 novembre 2026  
**Version :** 0.1.0  
**Branche :** master (9 commits devant `origin/master`)  
**Objet :** Inventaire exhaustif des features implémentées dans le code, gestion de la configuration dans l'UI, description de l'expérience utilisateur actuelle, et recommandations de changements structurels et UI/UX.

---

## 1. Vue d'ensemble

MobiQube est une boîte à outils Python (CLI + bureau PyQt6 + serveur MCP) pour l'évaluation de la sécurité des applications mobiles (Android principalement). Elle orchestre des moteurs tiers existants (MobSF, Frida, objection, mitmproxy, adb) derrière une couche commune basée sur un **registre d'engines**.

Trois interfaces partagent le même cœur :
- **CLI** (Typer + Rich) : `mobiqube <engine> <action>`
- **Bureau** (PyQt6) : `mobiqube ui`
- **MCP** (FastMCP) : `mobiqube serve`

---

## 2. Moteurs et fonctionnalités (analyse du code, pas seulement de la doc)

Le registre charge 12 engines. Chaque engine expose des actions via le décorateur `@action`. Voici l'inventaire détaillé extrait de `src/mobiqube/engines/` et du résultat de `mobiqube info`.

### 2.1 `sast` — Analyse statique via MobSF

| Action | Description |
|--------|-------------|
| `scan` | Analyse statique d'un APK/IPA/APPX en-process, retourne un résumé |
| `report` | Récupère le rapport JSON complet d'une analyse par hash |
| `scorecard` | Score de sécurité + trouvailles pour un hash |
| `files` | Liste les fichiers internes de l'app scannée |
| `file-content` | Lit un fichier interne (chemin relatif à la racine de l'app) |
| `recent` | Liste les analyses mises en cache localement |
| `export` | Exporte le rapport complet vers un fichier JSON dans le workspace |
| `delete` | Supprime un rapport mis en cache |
| `start-server` | Démarre le serveur web/REST MobSF (optionnel) |
| `stop-server` | Arrête le serveur MobSF |
| `server-status` | Rapport du statut optionnel du serveur MobSF |

**Fichiers impliqués :** `src/mobiqube/engines/sast.py`, `src/mobiqube/mobsf_client.py`, `src/mobiqube/mobsf_direct.py`

**Configuration associée :**
- `mobsf.url` — URL du serveur MobSF (défaut `http://127.0.0.1:8000`)
- `mobsf.api_key` — Clé API (stockée séparément du TOML via `credentials.py`)
- `mobsf.home` — Chemin du checkout MobSF source
- `mobsf.host` / `mobsf.port` — Hôte et port du serveur
- `mobsf.startup_timeout` — Délai d'attente au démarrage (défaut 180s)
- `mobsf.offline_profile` — Profil rapide sans téléchargement (défaut `true`)
- `mobsf.use_system_jadx` — Utiliser jadx système au lieu du téléchargement (défaut `true`)
- `mobsf.api_only` — REST uniquement, pas d'URLs web UI (défaut `true`)
- `mobsf.disable_authentication` — Désactive la login web UI (défaut `true`)
- `mobsf.async_analysis` — Analyse asynchrone (défaut `false`)
- `mobsf.domain_malware_scan` — Scan de malware de domaine (défaut `false`)
- `mobsf.vt_enabled` — VirusTotal (défaut `false`)
- `mobsf.secret_key` — Clé secrète Django auto-générée si unset
- `mobsf.in_process` — Servir MobSF en-process via waitress (auto dans build standalone)

**Gestion dans l'UI :** onglet **Settings > Engines > SAST**. Permet de saisir l'URL MobSF et la clé API. La clé est sauvegardée hors du fichier TOML (dans `credentials.py`) pour éviter de l'exposer en clair dans la config. Une fonction `verify_connection()` vérifie l'authentification via une requête GET authentifiée sur `/api/v1/scans`.

### 2.2 `dast` — Analyse dynamique via MobSF + Frida

| Action | Description |
|--------|-------------|
| `devices` | Liste les devices visibles par Frida (USB, remote, local) |
| `applications` | Liste les apps installées sur un device via Frida |
| `processes` | Liste les processus en cours sur un device via Frida |
| `dynamic-apps` | Liste les apps disponibles pour l'analyse dynamique MobSF |
| `dynamic-start` | Démarre une session d'analyse dynamique MobSF pour un hash |
| `dynamic-stop` | Arrête la session d'analyse dynamique |
| `dynamic-report` | Récupère le rapport JSON d'analyse dynamique |
| `install-app` | Installe un APK sur un device |
| `pull-apk` | Récupère les APK installés d'un device |
| `logcat` | Capture le buffer logcat du device |
| `screenshot` | Prend une capture d'écran du device |
| `start-activity` | Démarre une activité (composant) sur le device |
| `dumpsys` | Dump l'état runtime du device via dumpsys |
| `deeplink` | Envoie une URI/intention de deeplink au device |
| `activity-tester` | Lance chaque activité et prend une capture |
| `provision-frida-server` | Push et démarre un binaire frida-server sur un device rooté |

**Fichier impliqué :** `src/mobiqube/engines/dast.py`

**Configuration associée :** Dépend de `frida.device_id`, `mobsf.url`, `mobsf.api_key`.

**Gestion dans l'UI :** onglet **Dynamic (DAST)** dans les tabs principaux. Les outils de session (rail droit) incluent Frida Hooks, Runtime, App Data, Proxy, Network, Simulator.

### 2.3 `hooks` — Crochets Frida (20+ templates intégrés)

| Action | Description |
|--------|-------------|
| `list-templates` | Liste les templates de payloads Frida et leurs paramètres |
| `generate` | Rendu d'un payload Frida depuis un template ; sauvegarde optionnelle sur disque |
| `save-script` | Sauvegarde un script Frida (n'importe quel JS) dans un fichier |
| `combine` | Combine plusieurs hooks en un seul script hookant plusieurs fonctions |
| `test` | Teste un payload Frida contre une cible (défaut DIVA) et capture la sortie |
| `mobsf-scripts` | Liste la bibliothèque Frida de MobSF (~118 scripts Android + iOS) |
| `mobsf-script-source` | Affiche le code source d'un script MobSF par son ID |

**Fichier impliqué :** `src/mobiqube/engines/hooks.py`

**Configuration associée :** `frida.server_dir` — répertoire des binaires frida-server ; `frida.device_id` — hôte:port distant (pour USB).

**Gestion dans l'UI :** onglet **Source File** et outils de session **Frida Hooks**.

### 2.4 `runtime` — Exploration runtime via objection

| Action | Description |
|--------|-------------|
| `disable-ssl-pinning` | Désactive le pinning SSL via objection |
| `disable-root-detection` | Désactive la détection de root via objection |
| `keystore-list` | Liste les entrées du Android Keystore utilisées par une app |
| `list-classes` | Liste les classes chargées par une app via objection |
| `run-command` | Exécute une commande objection arbitraire contre une app |

**Fichier impliqué :** `src/mobiqube/engines/runtime.py`

**Gestion dans l'UI :** onglet **Dynamic (DAST)** et outil de session **Runtime**.

### 2.5 `proxy` — Capture de trafic avec mitmproxy

| Action | Description |
|--------|-------------|
| `start-capture` | Démarre une capture mitmproxy en arrière-plan |
| `stop-capture` | Arrête la capture en arrière-plan |
| `status` | Rapport du statut et métadonnées de la capture |
| `read-flows` | Décode un fichier de flow mitmproxy en résumé JSON |

**Fichier impliqué :** `src/mobiqube/engines/proxy.py`

**Configuration associée :**
- `proxy.mode` — `regular`, `transparent`, `wireguard`, `socks5`, `upstream` (défaut `regular`)
- `proxy.listen_host` — `0.0.0.0`
- `proxy.listen_port` — `8080`
- `proxy.web_port` — `8081`
- `proxy.wireguard_port` — `51820`

**Gestion dans l'UI :** onglet **Settings > Proxy** ; outil de session **Proxy**.

### 2.6 `network` — Mise en réseau d'interception (adb + mitmproxy)

| Action | Description |
|--------|-------------|
| `setup-local` | Réseau d'interception local complet : proxy + hints de câblage adb |
| `setup-anywhere` | Tunnel WireGuard d'interception pour un device N'IMPORTE OÙ |
| `host-ips` | Liste les adresses IP host qu'un device peut cibler (par interface) |
| `install-ca` | Pousse le certificat CA mitmproxy sur un device pour installation utilisateur |
| `set-device-proxy` | Pointe le proxy HTTP global d'un device vers l'hôte mitmproxy |
| `clear-device-proxy` | Efface le proxy HTTP global d'un device |

**Fichier impliqué :** `src/mobiqube/engines/network.py`

**Gestion dans l'UI :** outil de session **Network**.

### 2.7 `project` — Détection et scan de projets locaux

| Action | Description |
|--------|-------------|
| `detect` | Identifie un répertoire de projet ou un APK et affiche les preuves |
| `scan` | Vérifie un projet source Android/RN pour les risques de configuration et de source |
| `compare` | Compare deux rapports de scan par ID de trouvaille et couverture de règle |

**Fichiers impliqués :** `src/mobiqube/engines/project.py`, `project_checks.py`, `project_compare.py`

**Règles de scan implémentées :**
1. `DEBUGGABLE_RULE` — `android:debuggable="true"` dans les manifestes (root, main, release)
2. `HTTP_RULE` — Littéraux HTTP en clair dans le source (Kotlin, Java, React Native)
3. `LOG_RULE` — Logs de variables sensibles lues depuis AsyncStorage (React Native uniquement)

**Détection :**
- **React Native** : dépendance `react-native` dans `package.json`
- **Android** : présence de `AndroidManifest.xml` + fichiers Kotlin/Java
- **APK** : ZIP contenant un `AndroidManifest.xml`

**Gestion dans l'UI :** onglet **Source Scan** ; cible sélectionnée dans le rail gauche (Source Folder / APK file).

### 2.8 `sim` — Simulateur Android/Frida intégré (pas d'émulateur requis)

| Action | Description |
|--------|-------------|
| `status` | Décrit le device simulé intégré |
| `applications` | Liste les apps sur le device simulé |
| `processes` | Liste les processus sur le device simulé |
| `run-hook` | Génère + valide + simule un payload Frida contre la cible intégrée |
| `validate` | Valide un script Frida sans l'exécuter (vérifications heuristiques) |

**Fichier impliqué :** `src/mobiqube/engines/sim.py`

**Gestion dans l'UI :** outil de session **Simulator**.

### 2.9 `emulator` — Émulateur Android SDK (AVD)

| Action | Description |
|--------|-------------|
| `setup` | Installe le SDK (cmdline-tools, emulator, system image) et crée l'AVD |
| `accel-check` | Vérifie si l'ordinateur peut faire tourner l'émulateur (virtualisation matérielle) |
| `list-images` | Liste les images système Android disponibles |
| `provision` | Pipeline complet : setup, démarrage, root, LSPosed, modules, root checker |
| `start` | Lance l'émulateur dans sa propre fenêtre et attend le démarrage d'Android |
| `stop` | Arrête l'émulateur en cours |
| `status` | Rapport du statut SDK/AVD : outils, AVD, état en cours et rooté |
| `root` | Rroote l'émulateur en cours avec Magisk (via rootAVD) |
| `install-lsposed` | Installe LSPosed (Zygisk) dans l'émulateur rooté |
| `install-modules` | Installe les modules Xposed courants (ou un sous-ensemble choisi) |
| `add-module` | Ajoute et installe un module Xposed personnalisé (APK) |
| `list-modules` | Liste les modules curatés disponibles |
| `install-root-checker` | Installe l'app Magisk (gestionnaire root + vérificateur) |
| `log-tail` | Affiche les dernières lignes du log live de l'émulateur |

**Fichier impliqué :** `src/mobiqube/engines/emulator.py`

**Configuration associée :**
- `emulator.sdk_root` — Racine du SDK Android (auto-détecté depuis `ANDROID_SDK_ROOT`/`ANDROID_HOME` ou le workspace `android-sdk`)
- `emulator.avd_name` — `mobiqube`
- `emulator.api_level` — `33`
- `emulator.image_type` — `google_apis`
- `emulator.abi` — `x86_64`
- `emulator.headless` — `false`
- `emulator.boot_timeout` — `300.0`

**Gestion dans l'UI :** onglet **Emulator** et outil de session **Devices**.

### 2.10 `appdata` — Extraction de données d'applications (adb + sqlite)

| Action | Description |
|--------|-------------|
| `pull` | Récupère les fichiers de données d'une app (bases de données, shared_prefs) depuis la cible |
| `databases` | Liste les fichiers de données déjà récupérés pour une app |
| `tables` | Liste les tables d'une base de données SQLite récupérée |
| `rows` | Lit les lignes d'une table d'une base SQLite récupérée |
| `open` | Ouvre un fichier de données récupéré et le décrit (tables SQLite, XML, ...) |

**Fichier impliqué :** `src/mobiqube/engines/appdata.py`

**Gestion dans l'UI :** outil de session **App Data**.

### 2.11 `findings` — Stockage central des trouvailles

| Action | Description |
|--------|-------------|
| `add` | Ajoute une trouvaille au store |
| `list` | Liste toutes les trouvailles stockées |
| `delete` | Supprime une trouvaille par son ID |
| `clear` | Supprime toutes les trouvailles |
| `import-scan` | Importe les trouvailles depuis une analyse statique mise en cache |
| `report` | Génère un rapport de toutes les trouvailles dans un format choisi |
| `report-formats` | Liste les formats de rapport disponibles (PDF, HTML, XLSX, CSV, JSON, Markdown) |

**Fichier impliqué :** `src/mobiqube/engines/findings.py`

**Gestion dans l'UI :** onglet **Findings**.

### 2.12 `workflow` — Évaluations guidées (une étape)

| Action | Description |
|--------|-------------|
| `list-assessments` | Liste les évaluations à une étape que cet engine peut exécuter |
| `static-assessment` | Évaluation statique en une étape : scan, collecte des trouvailles, génération du rapport |
| `dynamic-smoke` | Test de fumée dynamique en une étape : exécute les vérifications Frida clés contre une app sur le simulateur |

**Fichier impliqué :** `src/mobiqube/engines/workflow.py`

**Gestion dans l'UI :** onglet **Workflow**.

---

## 3. Configuration

### 3.1 Hiérarchie de résolution (dans `config.py`)

L'ordre de priorité (du plus fort au plus faible) :
1. Arguments explicites passés à `load_config()`
2. Variables d'environnement préfixées `MOBIQUBE_*`
3. Fichier TOML (`--config`, `$MOBIQUBE_CONFIG`, ou chemin par défaut utilisateur)
4. Valeurs par défaut calculées de manière multiplateforme

### 3.2 Sections de configuration

| Section | Clés principales | Default | Prefixe env |
|---------|-----------------|---------|-------------|
| Racine | `workspace`, `log_level` | `~/.local/share/mobiqube`, `INFO` | `MOBIQUBE_` |
| `mobsf` | `url`, `api_key`, `home`, `host`, `port`, `startup_timeout`, `offline_profile`, `use_system_jadx`, `api_only`, `disable_authentication`, `async_analysis`, `domain_malware_scan`, `vt_enabled`, `secret_key`, `in_process` | voir `MobSFConfig` | `MOBIQUBE_MOBSF_` |
| `proxy` | `listen_host`, `listen_port`, `mode`, `wireguard_port`, `web_port` | voir `ProxyConfig` | `MOBIQUBE_PROXY_` |
| `frida` | `server_dir`, `device_id` | voir `FridaConfig` | `MOBIQUBE_FRIDA_` |
| `emulator` | `sdk_root`, `avd_name`, `api_level`, `image_type`, `abi`, `headless`, `boot_timeout` | voir `EmulatorConfig` | `MOBIQUBE_EMULATOR_` |

### 3.3 Champs persistés par l'onglet Settings (`PERSISTED_FIELDS`)

Dans `config.py`, la constante `PERSISTED_FIELDS` définit ce que l'onglet Settings peut écrire dans le fichier TOML :

```python
PERSISTED_FIELDS = {
    "": ["workspace", "log_level"],
    "mobsf": ["url", "home", "host", "port", "startup_timeout", "in_process",
              "offline_profile", "use_system_jadx", "api_only",
              "disable_authentication", "async_analysis",
              "domain_malware_scan", "vt_enabled"],
    "proxy": ["listen_host", "listen_port", "mode", "wireguard_port", "web_port"],
    "emulator": ["sdk_root", "avd_name", "api_level", "image_type", "abi", "headless", "boot_timeout"],
    "frida": ["server_dir", "device_id"],
}
```

**Note importante :** `mobsf.api_key` et `mobsf.secret_key` ne sont PAS dans cette liste. Elles sont gérées séparément via `credentials.py` (stockage hors TOML) pour des raisons de sécurité.

### 3.4 Chemins du workspace

Dans `Config` :
- `workspace` — racine du workspace (par défaut via `platformdirs`)
- `reports_dir` = `workspace / "reports"`
- `captures_dir` = `workspace / "captures"`
- `certs_dir` = `workspace / "certs"`
- `logs_dir` = `workspace / "logs"`
- `network_dir` = `workspace / "network"`

`ensure_dirs()` crée tous ces sous-répertoires idempotentement.

---

## 4. Gestion de la configuration dans l'UI/UX

L'interface de configuration se trouve dans l'onglet **Settings** (`src/mobiqube/gui/settings_view.py`).

### 4.1 Structure de l'écran Settings

- **Navigation latérale** : sections regroupées (général, MobSF, Proxy, Emulator, Frida, Engines)
- **Sélecteur d'engine** : pour configurer un engine spécifique (ex: SAST)
- **Formulaire de connexion MobSF** : champ URL, champ clé API
- **Boutons** : Save, Reset defaults, avec indication "Unsaved changes"
- **Stockage externe des clés** : `api_key` est sauvegardé via `credentials.py` (hors TOML), pas écrit dans le fichier de config

### 4.2 Flux de sauvegarde

1. L'utilisateur modifie un champ dans le formulaire
2. `has_unsaved_changes()` passe à `True`
3. L'utilisateur clique sur "Save"
4. `_save()` écrit dans le TOML via `save_config()` et dans le credential store via `write_mobsf_key()`
5. En cas d'échec d'écriture, une boîte de dialogue d'avertissement s'affiche
6. Si le fichier TOML a été modifié extérieurement, une question de confirmation s'affiche

### 4.3 Problèmes actuels de gestion config dans l'UI

| Problème | Impact |
|----------|--------|
| Pas de validation en temps réel des champs (port, URL, etc.) | L'utilisateur peut entrer des valeurs invalides |
| Pas de bouton "Test connection" immédiat dans le formulaire MobSF | L'utilisateur doit aller dans Dashboard pour vérifier |
| Pas d'export/import de configuration | Impossible de sauvegarder/restaurer une config complète |
| Les clés API sont séparées du TOML (bien pour la sécurité) mais pas visualisables | L'utilisateur ne sait pas si une clé est configurée sans aller voir ailleurs |

---

## 5. Description de l'UI/UX actuelle

### 5.1 Architecture de la fenêtre principale (`MainWindow`)

- Fenêtre sans bordure (`FramelessWindowHint`) avec contrôles de fenêtre personnalisés
- Taille par défaut : 1180 × 760
- Restauration de la géométrie et position via `QSettings`
- `QThreadPool` global pour l'exécution des tâches engine en arrière-plan
- Timer de rafraîchissement de connexion toutes les 30 secondes
- Drag-and-drop d'APK n'importe où dans la fenêtre pour lancer l'analyse statique

### 5.2 Onglets principaux (WorkspacePages)

1. **Home** — Écran d'accueil (projets, moteurs récents)
2. **Dashboard** — Vue d'ensemble des engines et des graphiques de trouvailles
3. **Static (SAST)** — Analyse statique d'APK (onglets : Permissions, Secrets, Components, Files, Raw JSON)
4. **Source Scan** — Scan de projet source Android/RN
5. **Dynamic (DAST)** — Analyse dynamique
6. **Emulator** — Contrôle de l'émulateur Android
7. **Findings** — Trouvailles du projet courant (vue isolée ; l'engine agrège pour CLI/MCP)
8. **Compare** — Comparaison de rapports avant/après
9. **Workflow** — Évaluations guidées en une étape
10. **Activity** — Journal des tâches du projet courant (global si aucun projet)
11. **Settings** — Configuration
12. **Source File** — Visualisation de fichiers source
13. **Help** — Aide et documentation CLI/MCP

### 5.3 Sidebar de navigation (DesktopShell)

**Mode accueil (welcome_mode = True) :**
- Sidebar large (210px) avec :
  - Marque "MobiQube" + "Development build"
  - Boutons navigation : Projects, Engines, Help
  - Footer avec bouton Settings et numéro de version
- Rail gauche (38px) avec boutons catégorie : Explorer, Source Scan, APK Analysis, Findings, Compare, Dynamic (DAST), Devices, Workflow
- Rail droit (38px) avec : Activity, Engines, Notifications
- Session tools (bas) : Frida Hooks, Runtime, App Data, Proxy, Network, Simulator
- Éditeur central empilé (pages + vue vide)

**Mode analyse (welcome_mode = False) :**
- Sidebar réduite (208px) avec navigation contextuelle (WorkspaceSidebar)
- Tree de navigation (contextNavigation) et fichiers (contextFiles)
- Documents (QTabBar) pour les onglets ouverts
- Session tools visible en bas

### 5.4 Écran d'accueil (HomeView)

> **Mise à jour (0.2.0)** : le modèle « projet » remplace les cibles éphémères.
> Home propose désormais **New Project**, **Open Project**, **Get from VCS** et un menu
> **More actions** (Import Report, Quick Scan, Demo Project), avec la liste des
> projets récents (cibles, nombre de findings, projet temporaire ou non).

Ancien comportement (0.1.0) :

- **Open Folder** — Sélectionne un dossier de projet Android/React Native
- **Open APK** — Sélectionne un fichier APK à analyser avec MobSF
- **Open Report** — Ouvre un rapport JSON existant

Liste des **Recent Projects** avec chemins cliquables.

### 5.5 Thème et design (theme.py)

- **Modes** : light, dark, system (défaut : dark)
- **Palettes** : LIGHT et DARK avec couleurs de fenêtre, base, texte, bordure, sélection, etc.
- **Couleurs de sévérité** : high (#e05561), warning (#d19a00), secure/good (#3fb950), info (#4aa3ff)
- **Badges de statut** (StatusBadge) : pills colorées pour ready, missing, error, pending
- **Police** : Segoe UI sur Windows (chargée depuis `C:\Windows\Fonts`)

### 5.6 Composants d'état

- **Workspace breadcrumb** : affiche le nom et chemin du projet courant
- **Progress bar** : animation pendant la détection de projet
- **Dismiss status** : bouton pour rejeter le statut occupé
- **Notifications** : menu déroulant (ex: "No failed tasks")
- **Engine filters** : filtres par statut (Ready, Configuration required, etc.) dans le Dashboard

---

## 6. Recommandations de changements dans la structure

### 6.1 Réorganisation du dossier `src/mobiqube/gui/`

Actuellement : 20+ fichiers plats dans `gui/`. Problème : difficulté de navigation à mesure que l'app grandit.

**Structure proposée :**

```
src/mobiqube/gui/
├── __init__.py
├── main.py              # MainWindow (orchestrateur)
├── worker.py            # Worker threads
├── theme.py             # Thèmes et styles QSS
├── icon.py              # Icônes
├── config_widgets.py    # Composants de formulaire réutilisables
├── pages/
│   ├── home_view.py
│   ├── dashboard_view.py
│   ├── sast_view.py
│   ├── project_view.py
│   ├── dast_view.py
│   ├── emulator_view.py
│   ├── findings_view.py
│   ├── compare_view.py
│   ├── workflow_view.py
│   ├── activity_view.py
│   ├── settings_view.py
│   ├── source_file.py
│   └── help_view.py
├── panels/
│   ├── session_tools.py
│   ├── workspace_sidebar.py
│   ├── desktop_shell.py
│   ├── engine_configuration.py
│   └── tool_window.py
├── widgets/
│   ├── status_badge.py
│   ├── form_scroll.py
│   ├── result_target.py
│   ├── window_chrome.py
│   └── emulator_screen.py
└── dialogs/
    ├── credentials_dialog.py
    └── connection_test_dialog.py
```

**Justification :** séparation claire entre pages (onglets principaux), panels (barres latérales, outils de session), widgets (composants atomiques) et dialogs (boîtes de dialogue modales).

### 6.2 Séparation configuration métier vs UI

Créer un module dédié `src/mobiqube/gui/config_manager.py` qui encapsule :
- Chargement/sauvegarde de config
- Validation des champs (URL, port, chemin)
- Test de connexion MobSF
- Gestion des credentials (api_key)

### 6.3 Normalisation des retours d'engine

Actuellement, chaque engine retourne des `dict` avec des structures non typées. Proposer des dataclasses Pydantic pour :
- `EngineStatus` (ready, details, error)
- `ScanResult` (findings, rules, summary)
- `Finding` (id, rule_id, path, line, severity, confidence, remediation, owasp)

---

## 7. Recommandations UI/UX

### 7.1 Améliorations immédiates (priorité haute)

| Domaine | État actuel | Recommandation |
|---------|-------------|----------------|
| **Test de connexion MobSF** | Uniquement dans Dashboard via `verify_connection()` | Ajouter un bouton "Test Connection" dans Settings > SAST avec retour visuel immédiat (badge vert/rouge) |
| **Validation des champs** | Aucune validation temps réel | Ajouter validation inline pour port (1-65535), URL (format valide), chemins (existence) |
| **États de chargement** | Progress bar basique + "busy" | Ajouter skeletons / placeholders pour les listes d'engines et de trouvailles |
| **Retour d'erreur** | Traceback Python dans console | Afficher des notifications in-app (toast/snackbar) avec actions de réessai |
| **Export de config** | Impossible | Ajouter bouton "Export Configuration" et "Import Configuration" dans Settings |

### 7.2 Améliorations structurelles UI (priorité moyenne)

| Domaine | État actuel | Recommandation |
|---------|-------------|----------------|
| **Navigation** | Sidebar + rail double (gauche/droite) confusing | Unifier en une seule navigation latérale avec sections collapsibles |
| **Fenêtre sans bordure** | `FramelessWindowHint` avec contrôles custom | Problèmes d'accessibilité et de gestion des fenêtres (maximiser, etc.) | Revenir à une fenêtre standard avec titre bar custom ou garder mais ajouter tous les raccourcis clavier |
| **Thème** | Light/Dark/System implémenté | Ajouter sélecteur de thème visible dans l'en-tête (pas seulement dans Settings) |
| **Responsivité** | Taille fixe 1180×760 | Ajouter support du redimensionnement avec breakpoints (compact, normal, wide) |
| **Accessibilité** | Quelques `setAccessibleName` | Ajouter labels ARIA, navigation clavier complète, contraste vérifié WCAG AA |
| **Multi-langue** | Anglais uniquement | Préparer le système de traduction (gettext / Qt tr()) |

### 7.3 Workflow utilisateur idéal (proposition)

```
Écran d'accueil
    ↓ (sélection projet ou APK)
Détection automatique du type (Android / RN / APK)
    ↓
Affichage des cibles détectées (Source Folder / APK file)
    ↓ (clic sur une cible)
Lancement du scan approprié (project scan OU sast scan)
    ↓
Affichage des résultats avec sévérités colorées
    ↓ (optionnel)
Comparaison avant/après remédiation
    ↓
Génération de rapport (PDF/HTML/JSON)
    ↓
Archivage dans Findings
```

### 7.4 Spécificités à corriger dans le code actuel

1. **`desktop_shell.py`** : La variable `title` (QLabel "MobiQube") est bien corrigée, mais il reste des risques de collision de variables dans les boucles (ligne 171, 189 utilisent `title` comme variable de boucle dans des générateurs — c'est OK car scope limité, mais à surveiller).

2. **`main.py`** : `self.tabs.tabBar().isHidden()` — les onglets principaux sont cachés, la navigation passe par le sidebar. Cela peut désorienter l'utilisateur qui ne sait pas où il est. Ajouter un indicateur de page active clair.

3. **`settings_view.py`** : Pas de test de connexion intégré. L'utilisateur doit naviguer vers Dashboard pour voir si MobSF répond.

4. **Gestion des credentials** : `credentials.py` existe mais n'est pas connecté à une UI dédiée. L'utilisateur ne peut pas voir/supprimer ses clés stockées.

---

## 8. Matrice de traçabilité Feature → Configuration → UI

| Feature | Fichier source | Clés config | Onglet UI | Rail / Session tool |
|---------|---------------|-------------|-----------|---------------------|
| SAST scan | `engines/sast.py` | `mobsf.*` | Static (SAST) | — |
| MobSF connection test | `mobsf_client.py` | `mobsf.url`, `mobsf.api_key` | Settings > SAST | — |
| Dynamic analysis | `engines/dast.py` | `mobsf.*`, `frida.*` | Dynamic (DAST) | — |
| Frida hooks | `engines/hooks.py` | `frida.server_dir` | Source File | Frida Hooks |
| Runtime (objection) | `engines/runtime.py` | — | Dynamic (DAST) | Runtime |
| Proxy (mitmproxy) | `engines/proxy.py` | `proxy.*` | Settings > Proxy | Proxy |
| Network setup | `engines/network.py` | — | — | Network |
| Project detect/scan | `engines/project.py` | — | Source Scan | Source Scan / APK Analysis |
| Findings | `engines/findings.py` + `projects.py` | — | Findings (projet courant) | Findings |
| Compare | `engines/project_compare.py` | — | Compare | Compare |
| Workflow | `engines/workflow.py` | — | Workflow | Workflow |
| Emulator | `engines/emulator.py` | `emulator.*` | Emulator | Devices |
| Simulator | `engines/sim.py` | — | — | Simulator |
| App data | `engines/appdata.py` | — | — | App Data |
| Activity log | `gui/activity.py` + `projects.py` | — | Activity (projet courant) | Activity |
| Dashboard | `gui/dashboard_view.py` | — | Dashboard | Engines |

---

## 9. Résumé des actions recommandées

1. **Structure** : Réorganiser `gui/` en sous-dossiers (`pages/`, `panels/`, `widgets/`, `dialogs/`)
2. **Configuration** : Créer `config_manager.py` pour centraliser validation et test de connexion
3. **UI/UX** : Ajouter test de connexion MobSF dans Settings, validation inline, export/import de config, notifications in-app
4. **Typage** : Introduire des dataclasses Pydantic pour les retours d'engine
5. **Accessibilité** : Compléter les labels, navigation clavier, contraste
6. **Tests** : Maintenir et étendre la suite `test_gui.py` pour couvrir les nouveaux composants

---

*Ce document est généré à partir de l'analyse du code source de MobiQube v0.1.0 et reflète l'état réel des implémentations (CLI, engines, GUI PyQt6, configuration, tests).*