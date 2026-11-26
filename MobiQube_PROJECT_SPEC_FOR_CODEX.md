# MobiQube project specification

MobiQube provides a shared Python core, a CLI and a PyQt6 Desktop for local Android application security assessment. The initial targets are React Native and Android Kotlin/Java projects and APKs. Windows is the verified development environment. Linux support is subject to testing.

## V1 scope

- Detect project type from manifests, dependency declarations and source files. Keep optional engine prerequisites visible in preflight and scan results.
- Add tested source and Android configuration rules with stable identifiers, severity, confidence, file and line evidence, and remediation guidance.
- Map findings to versioned OWASP MASVS and MASTG references where applicable. Produce canonical JSON and human-readable reports with evidence and engine status.
- Compare baseline and retest results using stable fingerprints and comparable engine coverage. Require explicit verification evidence before marking a finding fixed.
- Preserve the existing CLI, Desktop and engine behavior as new source checks are added. Validate installers before announcing them.

V1 excludes dependency CVE scanning, a web frontend, Flutter, new iOS engines, cloud accounts, automated exploitation and automated code patches.

## Validation milestones

1. Establish the MobiQube development environment, command-line interface and Desktop.
2. Add Android project detection and the first React Native, Kotlin and Java rules with fixtures.
3. Extend findings, evidence, MASVS/MASTG mapping and reporting.
4. Implement baseline comparison and reproducible remediation verification.
5. Document three to five verified fixes in the DIRNA case study and prepare the academic report and presentation.
6. Verify Windows and Linux packaging on the supported platforms.

See [implementation status](docs/IMPLEMENTATION_STATUS.md) for completed checks.
