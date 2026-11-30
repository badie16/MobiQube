# MobiQube — Fonctionnalités

## Analyse du code source

- Détection des projets React Native, Android Kotlin et Android Java, avec les fichiers qui justifient la détection.
- Identification des APK à partir de leur structure.
- Scan local de projets Android et React Native.
- Détection du débogage explicitement activé dans les manifestes Android pris en charge.
- Détection des URL HTTP littérales dans les sources Kotlin, Java et React Native.
- Détection de certains cas où une valeur sensible lue dans AsyncStorage est passée directement à un journal.

## Analyse statique des applications

- Analyse d’APK avec MobSF et prise en charge de l’analyse IPA dans le moteur.
- Résumé de l’application et de ses constats, selon les données renvoyées par MobSF.
- Inspection des permissions, du certificat, du manifeste, du réseau, des composants, du code, des binaires natifs et des API.
- Inventaire des traceurs, URL, domaines, adresses e-mail, chaînes, secrets potentiels et données SBOM lorsque ces données sont disponibles.
- Inspection des fichiers extraits et accès aux données JSON brutes.
- Consultation des analyses récentes et export des rapports.
- Évaluation statique guidée avec analyse, collecte des constats et génération d’un rapport.

## Constats, rapports et comparaison

- Rapport JSON versionné du scan source, avec résumé, couverture des règles et fichiers ignorés.
- Identifiant stable par constat source, statut, fichier, ligne, explication, correction proposée et références OWASP lorsqu’elles existent.
- Registre local des constats avec ajout manuel, import depuis l’analyse statique et suppression.
- Export du registre en JSON, CSV, Markdown, HTML, XLSX ou PDF.
- Comparaison de deux rapports de scan source par identifiant et couverture.
- Distinction entre constats nouveaux, persistants, non détectés et non testés.

## Analyse dynamique et appareil Android

- Inventaire des appareils, processus et applications disponibles pour les tests.
- Gestion des sessions d’analyse dynamique MobSF et consultation de leurs rapports.
- Installation d’APK sur un appareil de test, récupération d’APK, captures d’écran et consultation des journaux Android.
- Inspection des activités et des liens applicatifs sur une cible de test.
- Bibliothèque de scripts Frida, édition, combinaison, enregistrement et test en laboratoire.
- Inspection instrumentée via objection.
- Simulation locale de données, d’applications et de certaines opérations.
- Gestion de l’émulateur Android, de son état, de son journal et de son affichage.
- Inspection des fichiers d’application, des préférences et des bases SQLite.

## Analyse du trafic mobile

- Capture et lecture de flux enregistrés avec mitmproxy.
- Consultation de l’état de la capture.
- Configuration du réseau d’un appareil Android de test, en mode local ou WireGuard selon les dépendances disponibles.

## Outils communs

- Préflight global ou par moteur pour vérifier la disponibilité des dépendances.
- Journal des opérations avec état, sortie et erreurs.
- Configuration de l’espace de travail et des moteurs.
- Stockage local des rapports, constats, captures et journaux.
- Accès aux fonctions via CLI, application Desktop et intégration MCP selon les actions exposées.

L’analyse APK, l’instrumentation, l’émulation et l’analyse réseau dépendent des outils installés dans l’environnement.
