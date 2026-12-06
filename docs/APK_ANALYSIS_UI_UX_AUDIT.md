# MobiQube APK Analysis UI/UX audit

## Scope and evidence

This is a read-only audit of the desktop module, its report readers, the project store, and the in-process MobSF integration. The only deliverable is this document. UI behavior is established from the current repository and the existing tests as source evidence. No new scan or live UI exercise was performed for this audit.

The configured local workspace is `.venv/workspace`. The audit inspected eight readable Android report documents across the engine cache, one JSON export, and project scan snapshots. They represent **two distinct APKs**, AndroGoat and MSTG Android Java. An export and repeated snapshots count as documents, not as independent APKs or evidence of wider schema coverage. Both APK reports identify their analyzer version as `v4.6.9`. No IPA report was found in this sample. Examples below show public lab identifiers, aggregates, or schema shapes. Credentials, potential secrets, actual email addresses, discovered endpoints, arbitrary extracted strings, and hash values are omitted.

**Capability status.** **Implemented** means the stated action or display is connected through the desktop entry point. **Partial** means the page exists but drops available data, has limited interaction, or depends on a sparse payload. **Backend only** identifies an implemented operation or recorded field with no dedicated control on the named page. **Absent** means the capability was not found in the inspected implementation. Recommendations are proposals.

Source aliases used in the summary matrix link directly to the implementation. [V · SASTView](../src/mobiqube/gui/sast_view.py) · [S · WorkspaceSidebar](../src/mobiqube/gui/workspace_sidebar.py) · [M · MainWindow](../src/mobiqube/gui/main.py) · [E · SAST engine](../src/mobiqube/engines/sast.py) · [P · ProjectStore](../src/mobiqube/projects.py) · [T · Table helpers](../src/mobiqube/gui/table_tools.py) · [R · Reporting](../src/mobiqube/reporting.py).

## 1. Verified navigation

```text
APK PACKAGES                                      +
  Applications
  <APK; expands on selection>
    Overview
    Findings
    Configuration
      Permissions · Certificate · Manifest · Network · Components
    Code & Binaries
      Code Analysis · Binary / NDK · API · Strings · Secrets
    Indicators
      Malware Perms · APKID · Behaviour · NIAP · Perm Mapping
      Trackers · URLs / Domains / Email · SBOM · iOS (conditional)
    Files & Data
      Files · Raw JSON
  <other APKs remain visible>
```

- The activity-bar icon and **Scan → APK Analysis** enter **Applications**. An APK row, **Open** on an application row, Explorer's APK context action, or direct application open can enter that package. The same central APK Analysis document hosts both stacked pages. Selecting a package opens **Overview**, optionally reads an existing snapshot, and does not submit a scan. The active package expands and other packages collapse. Configuration, Code & Binaries, Indicators, and Files & Data are expandable heading groups, with no standalone central page.
- The hidden report tab bar and hidden internal section list back the sidebar. **Overview** is available before analysis through the APK tree. With a report, **Raw JSON** is always available. Other sections are admitted when any associated field exists and is non-null. An empty array or object therefore still shows an entry, while a missing or null field can hide one. Empty groups disappear. **iOS** is registered under Indicators and excluded for a selected filename ending in `.apk`; it is conditional on iOS fields otherwise. The in-process backend accepts APK and IPA, the no-project picker offers both, and the current-project Add APK dialog filters for APK.
- **Applications**, package nodes and section nodes are distinct actions. Package text or chevron can enter the package; arrow-triggered entry is queued. Group text or chevron toggles expansion. The tree syncs section highlighting to the hidden tab index. Enter/Return activates the selected row. No separate APK Back screen exists. [Shell](../src/mobiqube/gui/desktop_shell.py) · [Sidebar](../src/mobiqube/gui/workspace_sidebar.py#L304) · [Section admission](../src/mobiqube/gui/sast_view.py#L590) · [Top menu and direct open](../src/mobiqube/gui/main.py#L280).

## 2. Summary matrix

For a table row below, **table** includes the common interactions specified after the matrix. Full-report export is separate from per-row clipboard copying.

| Page | Purpose | Current UI | Available Data | Existing Actions | Missing Capabilities | Recommended UI | Source Files |
|---|---|---|---|---|---|---|---|
| Applications | Manage project APKs | Compact rows in a scroll area | Target label, size, package, latest success/date | Add, Open | Search, lifecycle/status distinctions | Searchable compact list | V, S, M, P |
| Overview | Identify the APK and qualify a scan | Header, history, metrics, metadata, collapsible hashes | App identity, SDKs, size, score, counts, hashes, icon | Scan, reanalyze, retry, history, copy, report export | Visible coverage/provenance distinctions | Structured metadata | V, M, E, P |
| Findings | Triage scorecard issues | Four-column table | Three severity buckets rendered, two additional observed | Sort, inspect, copy | Filters, evidence links, secure/hotspot states | Filtered table with richer inspector | V, T, M, R |
| Configuration | Group Android configuration data | Expandable sidebar heading | Five child pages | Expand/collapse | No standalone page | Sidebar group | S, V |
| Permissions | Review declared permission posture | Three-column table | Permission, status, info, stored description | Sort, inspect, copy | Description, status filters, usage links | Filtered table and inspector | V, T |
| Certificate | Review signing findings | Three-column table | Finding tuples, certificate text, summary | Sort, inspect, copy | Certificate identity and summary views | Metadata plus findings | V, T |
| Manifest | Review manifest policy findings | Three-column table | Finding fields, rule and component references, summary | Sort, inspect, copy | Rule/component links, XML navigation | Table and XML/evidence inspector | V, T, E |
| Network | Review transport configuration | Two-column table | Description, severity, scope, summary | Sort, inspect, copy | Scope grouping, config linkage | Scope-aware table and inspector | V, T |
| Components | Inventory Android entry points | Three-column table | Four component arrays, export metadata | Sort, inspect, copy | Non-activity export attribution, browsing links | Type-filtered component inventory | V, T |
| Code & Binaries | Group code and native data | Expandable sidebar heading | Five child pages | Expand/collapse | No standalone page | Sidebar group | S, V |
| Code Analysis | Inspect static rules | Four-column table | Key, standards, severity, file count, underlying evidence shape | Sort, inspect, copy | Rule explanation, file and line navigation | Rules with evidence master-detail | V, T |
| Binary / NDK | Inspect native-library checks | Four-column flat table | Per-library checks and structured values | Sort, inspect, copy | Per-library grouping and flags | Library/check master-detail | V, T |
| API | Inventory API use | Two-column table | Analyzer name/description and file mapping shape | Sort, inspect, copy | Full API identity, occurrences | Searchable API list with locations | V, T |
| Strings | Review extracted text | Two-column table with caps | Three source buckets | Sort, inspect, copy | Search, full strings, provenance, cap notice | Virtualized searchable list | V, T |
| Secrets | Review possible hardcoded secrets | One-column plaintext table | Secret candidate array | Sort, inspect, copy | Masking, controlled reveal, evidence | Masked results with inspector | V, T |
| Indicators | Group secondary signals | Expandable sidebar heading | Eight Android children and conditional iOS | Expand/collapse | No standalone page | Sidebar group | S, V |
| Malware Perms | Identify abuse-associated permissions | Three-column table | Two permission buckets and totals | Sort, inspect, copy | Descriptions and relation to Permissions | Compact categorized table | V, T |
| APKID | Identify toolchain and packaging indicators | Three-column flattened table | DEX path, indicator kind, value | Sort, inspect, copy | Per-DEX grouping and interpretation | Grouped table | V, T |
| Behaviour | Review behavioural rules | Three-column table | Description, severity, file-count shape | Sort, inspect, copy | Rule IDs and evidence locations | Rule/evidence master-detail | V, T |
| NIAP | Inspect NIAP analyzer output | Two-column table | Requirement key and description shape | Sort, inspect, copy | Coverage distinction and structured details | Requirement list and inspector | V, T |
| Perm Mapping | Match permissions to reported usages | Two-column table | Permission and location count shape | Sort, inspect, copy | Actual source locations | Permission/location master-detail | V, T |
| Trackers | Inventory detected tracking libraries | Two-column table | Tracker rows and catalog/detection totals | Sort, inspect, copy | Counts, searchable categories, empty state | Searchable tracker list | V, T |
| URLs / Domains / Email | Review extracted contact and network indicators | Three-column mixed table | Domains, URLs, emails, Firebase entries | Sort, inspect, copy | Accurate Firebase rows, safe display, provenance | Typed indicator table and inspector | V, T |
| SBOM | Inspect recorded package inventory | One-column table | Package names, observed versioned dependency strings | Sort, inspect, copy | Versioned list is currently omitted | Searchable dependency inventory | V, T |
| iOS | Inspect IPA-specific output | Three-column generic table | Seven adapter sections | Sort, inspect, copy | Structured data, full values, observed IPA verification | Structured per-analyzer sections | V, T, E |
| Files & Data | Group report artifacts | Expandable sidebar heading | Files and JSON | Expand/collapse | No standalone page | Sidebar group | S, V |
| Files | Browse extracted artifacts | File tree and text preview | Paths, text, decoded AXML, hex preview | Select, expand, preview, copy text | Search, line navigation, artifact export, race handling | File explorer with specialized previews | V, E |
| Raw JSON | Inspect exact retained report payload | Read-only monospaced text | Entire loaded report dictionary | Select/copy, global JSON export | Search, structured tree, path copy, lazy rendering | JSON tree and raw view | V, M, R |

### Common interactions on report tables

`_Table` is a read-only `QTableWidget` with row selection, alternating rows, sortable headers, no wrapping, and a stretching final column. Column labels below are exact. The configured severity column uses `SeverityItem`, severity colors where recognized, and an initial severity sort. Other values are strings, so textual sizes, counts and identifiers do not acquire numeric or semantic sorting. Row selection shows a right-side `QPlainTextEdit` inspector containing **the same rendered cells**, formatted as column title followed by cell text. It clears and hides when there is no row selection. Rows have no custom double-click route to evidence, Files, another section, or the project Findings register. Right-click copies the cell or selected rows as TSV, JSON, or Markdown. Clipboard JSON describes the rendered cells, including any truncation. No table-specific file export, text search, or filter is wired to these pages. The toolbar search button focuses the APK sidebar; it supplies no report query. Empty sections are generally blank tables with headers. [Shared table](../src/mobiqube/gui/sast_view.py#L61) · [Inspector](../src/mobiqube/gui/sast_view.py#L625) · [Clipboard helpers](../src/mobiqube/gui/table_tools.py#L80) · [Toolbar search](../src/mobiqube/gui/main.py#L314).

## 3. Detailed page inventory

### Applications

- **Purpose and status.** Implemented project-level APK inventory and entry point. Analysis status is partial because the list equates a recorded successful SAST scan with **Analyzed** and otherwise shows **Not analyzed**.
- **UI and interaction.** `QStackedWidget` landing page with title, subtitle, count, a scroll area of compact rows, generic cube icons, APK labels, optional package/size text, optional latest scan date and **Open** per row. The header shows **Add APK** when populated; the empty state displays **No APKs imported.** and its own Add APK button. The sidebar plus invokes the same import flow. Open or the matching sidebar APK enters Overview. Rows themselves have no selection inspector, double-click, search, sort, filter, remove, or per-row export action.
- **Data.** Project `Target` objects of kind `apk` provide ID, path, label, persisted byte size and optional `metadata.package_name`. Latest successful `ScanRecord` per target supplies date and package in `summary.package_name`; if unavailable, a quiet worker attempts to read `package_name` from that scoped snapshot. The local pair includes `owasp.sat.agoat` and `sg.vp.owasp_mobile.omtg_android`. Target state and persisted SHA256 are not rendered on this page. Running, failed, missing file, and changed-on-disk states are absent as dedicated indicators.
- **Proposal.** Keep compact rows and show reliable target availability and last scan state. Add search only where project APK counts justify it. Keep archive/remove actions separate from scanning. [View](../src/mobiqube/gui/sast_view.py#L271) · [Import](../src/mobiqube/gui/main.py#L1033) · [Target model](../src/mobiqube/projects.py#L91).

### Overview

- **Purpose and status.** Implemented individual APK identity, scan selection and launch. Report completeness and provenance presentation are partial.
- **UI and interaction.** Selectable header values, breadcrumb text, optional decoded report icon with Android fallback, **Analyze / Reanalyze / Retry**, scan history combo, and readiness notice with **Open Engines** when unavailable. A horizontal strip shows **Security score**, **High**, **Warnings**, **Info**. The scrollable label/value layout has **Application name**, **Package identifier**, **Version**, **Minimum SDK**, **Target SDK**, optional **Maximum SDK**, **Main activity**, **File name**, and **File size**. **File integrity & hashes** is a toggle with selectable SHA256, SHA1 and MD5 and an individual **Copy** action. There is no table, row inspector, double-click action, or search. Breadcrumbs are labels. A bottom analysis log gives stage/error text. An unscanned package shows available target metadata and Analyze, with scores and hashes hidden.
- **Data.** Scalars from `app_name`, `package_name`, `version_name`, `version_code`, `size`, `min_sdk`, `target_sdk`, `max_sdk`, `main_activity`, `file_name`, `icon_path`, and the three hash fields. `appsec.security_score` is rendered over 100 and list lengths drive the three displayed counts. `ScanRecord.created_at`, ID and snapshot path drive history. AndroGoat shows 1.0 (1), 2.64 MB, SDK 18/26, score 44 and counts 6/7/0; MSTG shows 1.0 (1), 11.03 MB, SDK 21/28, score 74 and counts 1/3/0. Both sample `max_sdk` values are empty. `app_type`, `scan_type`, MobSF `version`, and scorecard `secure`/`hotspot` are not displayed here. File → Export Report uses the selected report; PDF scope is narrower than JSON.
- **Proposal.** Keep the existing structured layout. Add a small scan provenance line with analyzer version, date/time zone and coverage where supported. Link each scorecard count to a matching Findings filter only after those filters exist. [Overview](../src/mobiqube/gui/sast_view.py#L433) · [Projection and icons](../src/mobiqube/gui/sast_view.py#L914) · [History](../src/mobiqube/gui/sast_view.py#L721).

### Findings

- **Purpose and status.** Partial scorecard triage. The view implements a subset of the actual scorecard rather than a complete evidence inventory.
- **UI and interaction.** Table with **Severity | Category | Issue | Description**. Selection, sort, inspector, clipboard and double-click behavior follow the common table contract. There are no severity filters, finding-specific actions, remediation controls or links to the project Findings register.
- **Data.** Iterates `appsec.high`, `warning`, `info` arrays. Severity is the bucket, Category is `section`, Issue is `title`, Description is whitespace-normalized `description`. AndroGoat has 13 rendered issues, including categories such as certificate and network. Its scorecard also stores one secure entry and one hotspot. MSTG has four rendered issues, one secure entry and two hotspots. Those extra buckets are absent from this table, project SAST auto-import, and the selected-analysis PDF. The sampled entry objects contain only `section`, `title`, `description`. Project import accepts optional rule, file, line, remediation and OWASP fields when supplied, but their existence is not established for the sample. [Table adapter](../src/mobiqube/gui/sast_view.py#L995) · [Project import](../src/mobiqube/gui/main.py#L468) · [PDF projection](../src/mobiqube/reporting.py#L59).
- **Proposal.** Severity/category filters and a richer inspector. Preserve stable source references and present remediation/evidence only when the payload supports the relationship.

### Configuration

- **Purpose/UI/status.** Implemented expandable sidebar heading for five Android report sections. It has no table, inspector, data projection, sort/filter, copy, double-click navigation to a separate page, or export of its own.
- **Data and proposal.** Visibility follows populated child keys, including present empty collections. Keep it as a compact heading, with any future child badges based on known counts or readiness. [Section definitions](../src/mobiqube/gui/sast_view.py#L511) · [Tree](../src/mobiqube/gui/workspace_sidebar.py#L314).

### Permissions

- **Purpose/status.** Partial declared-permission review. **Permission | Status | Info**. Common sort, copied rows, and cell-derived inspector; no double-click drill-down, filters or usage links.
- **Data.** `permissions` maps permission names to objects with observed string `status`, `info`, and `description`. The UI reads only the first two properties. AndroGoat has three entries, including `android.permission.INTERNET` with `normal` and `READ_EXTERNAL_STORAGE` with `dangerous`; MSTG has two. The style treats status as the severity-like column. Full permission descriptions are stored and remain in Raw JSON.
- **Proposal.** Status-filtered table, inspector with full description and a related Perm Mapping action when matching evidence exists. [Adapter](../src/mobiqube/gui/sast_view.py#L1002).

### Certificate

- **Purpose/status.** Partial signing posture. **Severity | Finding | Detail**. Common selection, sort and clipboard. No double-click certificate viewer, field search, or summary view.
- **Data.** `certificate_analysis.certificate_findings` contains observed three-element arrays `[severity, finding, detail]`; the adapter also allows two-element sequences with blank detail. Details are whitespace-normalized. AndroGoat has four rows including one high; MSTG has two rows (info and warning). The report also contains a 22-line `certificate_info` string for each and a `certificate_summary` object with `high`, `info`, `warning` counts, currently omitted from the structured UI.
- **Proposal.** Certificate text or parsed metadata alongside a findings table. Keep certificate identity and interpretation visibly separate. [Adapter](../src/mobiqube/gui/sast_view.py#L1009).

### Manifest

- **Purpose/status.** Partial manifest warning review. **Severity | Issue | Description**. Common table behaviors; row selection does not jump to a manifest element and double-click does not open XML.
- **Data.** `manifest_analysis.manifest_findings[]` object fields `severity`, `title`, `description` render. Observed `component` string arrays, `name`, `rule` and `manifest_summary` counters (`high`, `warning`, `info`, `suppressed`) are unused. AndroGoat has seven entries, MSTG two. `AndroidManifest.xml` appears in both archive file lists and the Files reader has an AXML decode path. That is a separate action.
- **Proposal.** Finding table with rule/component inspector and a link to the manifest preview. Label match confidence if the report provides no line. [Adapter](../src/mobiqube/gui/sast_view.py#L1018) · [AXML preview](../src/mobiqube/engines/sast.py#L421).

### Network

- **Purpose/status.** Partial review of static network-security findings. **Severity | Finding**. Common table behaviors; selecting a row shows only severity and description. No filter or double-click origin action.
- **Data.** `network_security.network_findings[]` provides `severity`, `description` and observed `scope` arrays. Only severity and normalized description render. AndroGoat contains three rows, two high and one warning. MSTG contains an empty list and empty `network_summary`, so the page can be navigable yet blank. Observed populated summary keys include `high`, `info`, `secure`, `warning`.
- **Proposal.** Scope-aware table and inspector with an explicit empty state. Link configuration files only when a verifiable path is present. [Adapter](../src/mobiqube/gui/sast_view.py#L1025).

### Components

- **Purpose/status.** Partial Android entry-point inventory. **Type | Name | Exported**. Common table behaviors. No type filter, manifest/component navigation, or custom double-click.
- **Data.** String arrays `activities`, `services`, `receivers`, and `providers` become rows. **Exported** is `yes` only by membership in `exported_activities`; all other cells are blank. The singular column value is generated by removing the last character of the source key, so `activities` yields `activitie`. AndroGoat reports 25 activities, one service and one receiver. Its `exported_count` records one exported service and one exported receiver, information that the row mapping cannot attribute. MSTG reports 23 activities and one provider. `browsable_activities` and aggregate `exported_count` are not exposed here.
- **Proposal.** Type-filtered inventory. Distinguish explicit false, unknown and aggregate-only export data. Attach related manifest evidence where identity can be established. [Adapter](../src/mobiqube/gui/sast_view.py#L1177).

### Code & Binaries

- **Purpose/UI/status.** Implemented expandable heading for five code/native pages. No central view, own data, filters, clipboard or export. Its child ordering and visibility come from the report section map.
- **Proposal.** Keep the heading and distinguish rule findings from inventory-style lists in the child layouts. [Section map](../src/mobiqube/gui/sast_view.py#L511).

### Code Analysis

- **Purpose/status.** Partial static-rule results. **Severity | Rule | Standards | Files**. Common selection, sort and clipboard. The inspector has only a count for files; there is no double-click source navigation.
- **Data.** Adapter expects `code_analysis.findings` as rule-keyed object, per-rule `metadata` and `files`. It renders `metadata.severity` (fallback `info`) and joins nonempty `cwe`, `owasp-mobile`, `masvs`; file count is `len(files)`. Actual file entries and other metadata are unused. Both sampled `findings` and `summary` objects are empty. These adapter keys are verified in code; populated standards or line evidence were not observed in this dataset.
- **Proposal.** Rule list with a structured inspector for evidence and source references. Keep analyzer coverage visible before interpreting an empty result. [Adapter](../src/mobiqube/gui/sast_view.py#L1032).

### Binary / NDK

- **Purpose/status.** Partial review of native-library mitigations. **File | Check | Severity | Description**. Common table behaviors, with severity sorting on the third column, no jump to library preview or mitigation filter.
- **Data.** Android `binary_analysis[]` contains library objects keyed by `name` and checks `nx`, `pie`, `stack_canary`, `relocation_readonly`, `rpath`, `runpath`, `fortify`, `symbol`. Rows require a check object with a severity. The samples show native fields such as `is_nx`, `is_pie`, `has_canary`, `relro`, `is_fortified`, `is_stripped`, `rpath` and `runpath` in check objects. They are not structured columns. MSTG has 11 library objects and 88 rendered checks; AndroGoat has none. A dict-shaped payload is skipped by this table.
- **Proposal.** Library-first master-detail with compact checks and their raw evidence. Cross-link to a matching Files node without reading its bytes until requested. [Adapter](../src/mobiqube/gui/sast_view.py#L1045).

### API

- **Purpose/status.** Partial inventory of APIs identified by the Android analyzer. **API usage | Files**. Common sort, selection and copy. No API filter or file drill-down.
- **Data.** Expects `android_api` as mapping from API keys to result objects. It uses `metadata.description` or the key and displays `len(files)`. The canonical key when description is provided, extra metadata and the file mapping itself are omitted from the view. Both local objects are empty; a populated API occurrence is unverified.
- **Proposal.** Searchable API list with the original key pinned in the inspector and navigable locations when present. [Adapter](../src/mobiqube/gui/sast_view.py#L1060).

### Strings

- **Purpose/status.** Partial resource/code/native string inventory. **Source | String**. Common table behaviors. No substring search, source filter, original multi-line view, or double-click provenance action.
- **Data.** `strings.strings_apk_res`, `strings_so`, `strings_code` are source buckets. Android resources are strings in the sample and native rows include objects. The UI takes only the first value of a dict, normalizes whitespace, truncates at 200 characters, and caps each source at 1,500 rows. AndroGoat has 1,400 resource strings; MSTG has 1,767 resource strings and 11 native entries, so 267 resource entries are omitted before any filtering. Raw JSON retains those entries. Values are omitted here because arbitrary strings may be sensitive.
- **Proposal.** Virtualized searchable list with source filters, full-value inspector and explicit result counts. Preserve raw values for selective copy. [Adapter](../src/mobiqube/gui/sast_view.py#L1077).

### Secrets

- **Purpose/status.** Implemented plaintext rendering, partial review workflow. **Possible hardcoded secret** is the single column; the shared inspector repeats that value. Sort and copy work, including raw values. No masking, controlled reveal, source jump, per-row disposition or search.
- **Data.** `secrets[]` contains strings in the local sample. AndroGoat has one candidate and MSTG six. Values are redacted. The adapter renders the values directly and does not attach a location. A scorecard category may indicate a related issue, but there is no implemented stable join between the lists.
- **Proposal.** Masked searchable list with deliberate reveal/copy, a separate full-value inspector and source links only when backed by data. Keep clear labeling that these are candidates. [Adapter](../src/mobiqube/gui/sast_view.py#L1174).

### Indicators

- **Purpose/UI/status.** Implemented expandable sidebar heading that groups eight Android indicator pages plus conditional iOS. It has no shared indicator dataset, central view, independent filters, copy or export.
- **Proposal.** Keep a heading only, with child sections grouped around interpretation rather than implying that every indicator is a finding. [Section map](../src/mobiqube/gui/sast_view.py#L511).

### Malware Perms

- **Purpose/status.** Partial context on permissions commonly abused by malware. **Permission | Type | Description**. Common sorting, inspector and copy. Description is blank on every rendered row by construction; no related permission link or filter.
- **Data.** `malware_permissions.top_malware_permissions[]` creates `top-abused` rows, `other_abused_permissions[]` creates `abused`. Both arrays are permission names; `total_malware_permissions` and `total_other_permissions` are stored but unused. Local examples have three and two top-abused entries respectively, and no other entries. This classification describes the permissions, rather than asserting the APK is malicious.
- **Proposal.** Bucket-filtered permission table with a linked permission description when names match and a short explanation of the category. [Adapter](../src/mobiqube/gui/sast_view.py#L1068).

### APKID

- **Purpose/status.** Partial review of packaging and toolchain indicators. **DEX | Type | Value**. Common table behaviors. Double-click does not open the DEX or an interpretation.
- **Data.** `apkid` maps DEX names/paths to indicator objects, whose values can be list or scalar. Lists expand one row per value. Local entries use `compiler` and `anti_vm`; AndroGoat has eight anti-VM values and one compiler value, MSTG two and one. The UI preserves labels and values but adds no grouping or confidence.
- **Proposal.** Per-DEX expandable grouping, indicator-type filter and contextual descriptions. Keep the full indicator values rather than converting them to severity. [Adapter](../src/mobiqube/gui/sast_view.py#L1112).

### Behaviour

- **Purpose/status.** Partial review of behavioural analyzer rules. **Severity | Behaviour | Files**. Common interactions. There is no sort by numeric count, no filter and no source file navigation.
- **Data.** Expects `behaviour` mapping of rule ID to `metadata` and `files`. It renders `metadata.severity` (default info), description or rule ID, and the length of the file collection. When a description exists, the rule ID is not displayed and file references are reduced to a count. Both local objects are empty, so filled shapes are adapter expectations only.
- **Proposal.** Behaviour master-detail with a stable rule ID and an evidence list. Expose unexecuted/empty states where the input contains enough evidence to distinguish them. [Adapter](../src/mobiqube/gui/sast_view.py#L1121).

### NIAP

- **Purpose/status.** Partial exposure of NIAP analyzer entries. **Requirement | Detail**. Common table behavior. No filters, explicit coverage state, or standards/evidence deep link.
- **Data.** `niap_analysis` is read as a requirement-keyed object. For dict values the table shows normalized `description`; otherwise it stringifies the value. Keys beyond description are not projected. Both samples contain an empty object. Empty rows therefore do not establish compliance or that NIAP checks were executed.
- **Proposal.** Requirements list with a detail inspector, and verified coverage markers only when supported. [Adapter](../src/mobiqube/gui/sast_view.py#L1129).

### Perm Mapping

- **Purpose/status.** Partial mapping of permissions to analyzer-reported locations. **Permission | Files**. Common table behavior. The inspector repeats a count and double-click has no location navigation.
- **Data.** `permission_mapping` maps permission labels to a list, dict, or scalar that the adapter wraps as one item. UI renders `N location(s)`. It discards the locations and does not match against `permissions`. Both samples have empty objects, so populated mapping record shapes are unverified locally.
- **Proposal.** Permission/location master-detail. Preserve path and any associated lines as typed data and link to Files only after resolving the location. [Adapter](../src/mobiqube/gui/sast_view.py#L1136).

### Trackers

- **Purpose/status.** Partial tracker inventory. **Tracker | Categories**. Common selection, sort and copy. No search, category filter, count display or link to matched sources.
- **Data.** `trackers.trackers[]` supplies `name` and `categories` if entries exist. Categories become a string in the table. Both reports have an empty list, `detected_trackers: 0` and `total_trackers: 432`; the counters are stored and not rendered by this adapter. Scorecard also records tracker aggregates.
- **Proposal.** Compact list with category filtering and a zero-detected state that includes the reported catalog context. Do not add vendor/source attribution unless the report supports it. [Adapter](../src/mobiqube/gui/sast_view.py#L1086).

### URLs / Domains / Email

- **Purpose/status.** Partial extracted indicator inventory, with a verified Firebase mapping problem. **Type | Value | Location**. Common table behavior. Values are plain text, with no navigation to the network, external URLs, or source file. No search, type filters or redaction controls.
- **Data.** Domain map keys render as domain names, `bad == "yes"` maps Type to `malware`, and `geolocation.country_short` occupies Location. `urls[]` and dictionary-shaped `emails[]` flatten their nested arrays using `path`; the adapter also permits scalar email entries. Firebase reads a `url` field and `open` flag or displays a scalar. The one actual Firebase entry instead contains `severity`, `title`, and `description`, giving **firebase | None | blank** in the current adapter. Both domain objects are empty. AndroGoat has three URL values and one email; MSTG has seven URL values. The literal values are redacted.
- **Proposal.** Typed indicator table with separate source and annotation roles. Render Firebase records according to their actual shape, with detail text and controlled copy. Never infer a URL field from a description unless parsing and validation are explicit. [Adapter](../src/mobiqube/gui/sast_view.py#L1093).

### SBOM

- **Purpose/status.** Partial view of stored dependency inventory. **Package / dependency**. Common table behavior, with no search, version field, license, vulnerability analysis, or artifact-specific export.
- **Data.** Only `sbom.sbom_packages[]` is read. Dict values display `name` or their string representation; other values are cast to string. Both fixture package arrays are empty. MSTG has **32** `sbom_versioned[]` strings, including `androidx.appcompat:appcompat@1.0.0` and `androidx.arch.core:core-runtime@2.0.0`, with zero visible SBOM rows. AndroGoat has neither list populated. No additional SBOM properties are established by this sample.
- **Proposal.** Searchable package/version inventory based on both verified report fields, with an inspector for source values. Keep this focused on recorded inventory. [Adapter](../src/mobiqube/gui/sast_view.py#L1144).

### iOS

- **Purpose/status.** Partial, conditional IPA fallback. **Section | Property | Value**. Common copy, sort and inspector behavior applies as a table; it has no dedicated section filters or editor. No IPA report was present to validate populated UI behavior.
- **Data.** Adapter accepts `info_plist`, `ats_analysis`, `binary_info`, `macho_analysis`, `dylib_analysis`, `framework_analysis`, `appstore_details`. Dicts become rows per key, lists per index, and truthy scalars a single row. Values normalize whitespace and truncate at 160 characters before entering the table, so the inspector cannot recover originals. The sidebar suppresses this section for APKs. IPA analysis itself is implemented in the backend wrapper.
- **Proposal.** Schema-driven inspector per analyzer section once representative IPA reports are available. Leave unsupported values accessible as raw JSON, and preserve platform-specific headings. [Adapter](../src/mobiqube/gui/sast_view.py#L1151) · [IPA backend](../src/mobiqube/mobsf_direct.py#L164).

### Files & Data

- **Purpose/UI/status.** Implemented sidebar grouping for Files and Raw JSON. No central section, own data, own clipboard, export, or filter. Expand/collapse is the only action on the heading.
- **Proposal.** Keep the group and make the two child views use the same scan identity and search conventions. [Section map](../src/mobiqube/gui/sast_view.py#L511).

### Files

- **Purpose/status.** Implemented basic extracted-file browser; advanced viewing and async interaction are partial.
- **UI and interactions.** Horizontal splitter with one-column `QTreeWidget` (**Internal files**) and read-only monospaced `QPlainTextEdit`. Directory expansion uses the tree. Selecting a file immediately starts a worker, shows a loading line and displays path/byte size plus decode/binary/truncation flags. Selecting a directory does not request content. Double-click has no separate file action; ordinary tree expansion remains available. Text is selectable and copyable. There is no file search, syntax highlighting, line jump, hex navigation, save/export selected file, or link from analysis tables. Without a report hash selection cannot preview a file. A missing extraction produces **Cannot open**, not a replacement view.
- **Data/backend.** `files[]` contains relative path strings, sorted and split on `/`; snapshots show 467 AndroGoat and 570 MSTG paths, including `AndroidManifest.xml`, `classes.dex`, `resources.arsc`. The preview reads beneath the hash-specific extraction directory and checks resolved-path containment. It attempts Android binary XML decode first, then UTF-8, then a 16-byte-per-line hex/ASCII dump. Default text limit is 300,000 bytes, binary preview is limited to 64 KiB, and successfully decoded AXML is returned in full. The implementation reads the entire file before slicing. A newer selection in the same loaded report does not invalidate a prior read, so a late worker can overwrite the preview for the currently selected file.
- **Proposal.** Lazy file explorer with filename/path search, explicit preview type, line and offset navigation, bounded reads, and selection-specific cancellation/response identity. Consolidate file-to-evidence navigation here. [Tree and viewer](../src/mobiqube/gui/sast_view.py#L640) · [Async selection](../src/mobiqube/gui/sast_view.py#L1209) · [Reader](../src/mobiqube/engines/sast.py#L421).

### Raw JSON

- **Purpose/status.** Implemented complete retained-payload inspection and raw JSON export, partial navigation for large documents.
- **UI and interactions.** Read-only monospaced `QPlainTextEdit` with a placeholder. Standard text selection/copy. No structured node selection, double-click action, syntax highlighter, document search, JSON path copy, or navigation to rendered sections. **File → Export Report… → Raw report** saves the loaded report dictionary. **File → Open Report…** separately opens a local JSON object in a dialog and does not replace APK Analysis history.
- **Data and limitations.** Every value of the selected report is serialized with `json.dumps(..., indent=2, default=str)`. This is the stored report dictionary after initial backend serialization, not an independent rescan or parse of the APK. Hidden fields, normalized UI truncation originals, and sensitive strings remain accessible. The UI serializes the full report eagerly on each population, even when Overview is shown. Local cache sizes are approximately 157 KiB and 904 KiB.
- **Proposal.** Lazy model-backed JSON tree with in-document search, copy value/path, and a raw-text mode. Keep export explicitly scoped to the selected scan. [Raw viewer and populated data](../src/mobiqube/gui/sast_view.py#L844) · [Export](../src/mobiqube/gui/sast_view.py#L883) · [Standalone report dialog](../src/mobiqube/gui/main.py#L1241).

## 4. Local MobSF report schema and coverage

### All 53 observed top-level fields

These groups are exhaustive for the inspected snapshots. Type is the observed JSON type, including zero-length objects or arrays. **Ignored** means no use in the structured APK page, sidebar, or scan association was identified. Raw JSON still renders all fields and JSON export retains them. For multi-use fields, the most relevant use is shown.

| Observed keys | Type | Present use and gaps |
|---|---|---|
| `app_name`, `file_name`, `main_activity`, `package_name`, `size` | strings | Overview. File/package names also feed project summary and exports. The reported size is already formatted in both samples. |
| `min_sdk`, `target_sdk`, `max_sdk`, `version_name`, `version_code` | strings | Overview. An empty maximum SDK is omitted. Android version code is a string in both observed reports. |
| `icon_path` | string | Overview resolver. Application list uses a generic icon. A PNG with the reported basename exists in the local MobSF downloads folder for both APKs. |
| `md5`, `sha1`, `sha256` | strings | Overview file integrity. Local lengths are 32, 40 and 64 hex-character positions respectively; literal digests omitted. |
| `hash`, `scan_type` | strings | Hash keys cache/extraction and is used in the history callback; observed values have length 32. Scan type is included in engine scan/recent summaries, with no dedicated visible Overview field. Both observed types are APK. iOS sidebar exclusion checks the filename suffix. |
| `app_type`, `title`, `version` | strings | Ignored in structured views. Observed `app_type` is APK and `version` is MobSF `v4.6.9`; app version is separately in `version_name` and `version_code`. |
| `appsec` | object | Partial Overview and Findings projection. Same three severities appear in project import and PDF; `secure`, `hotspot`, tracker totals and duplicate app fields are omitted by those projections. |
| `activities`, `exported_activities`, `providers`, `receivers`, `services` | arrays | Components, including activity-only export membership. |
| `browsable_activities`, `exported_count` | objects | Ignored in structured views. Browsable object empty locally; export counts cover activities, services, receivers and providers. |
| `permissions`, `certificate_analysis`, `manifest_analysis`, `network_security` | objects | Configuration tables. Full permission/certificate descriptions, component/rule references, network scope and summaries are selectively omitted as detailed above. |
| `code_analysis`, `android_api`, `strings` | objects | Code & Binaries. Counts or bounded text replace some source data. |
| `binary_analysis`, `secrets` | arrays | Native checks and sensitive candidate values. |
| `apkid`, `behaviour`, `malware_permissions`, `niap_analysis`, `permission_mapping`, `trackers`, `sbom` | objects | Indicator tables. Readiness and totals are mostly absent; `sbom_versioned` is omitted. |
| `domains` | object | Extracted indicator rows, using name, bad flag and country in adapter. Empty in both samples. |
| `emails`, `firebase_urls`, `urls` | arrays | Extracted indicator rows. Local Firebase record shape differs from the projection. |
| `files` | array | Extracted internal paths. File bytes are obtained separately from disk. |
| `file_analysis`, `libraries`, `logs` | arrays | Ignored in structured views. MSTG has two `file_analysis` objects with string `finding` and array `files`. `libraries` is empty locally. Raw analyzer logs contain objects with `status`, `timestamp`, `exception` keys and 40/51 entries in the two reports; the desktop analysis log emits its own shorter stage log. |
| `js_analysis`, `playstore_details` | objects | Ignored in structured views. Observed JavaScript object keys are `findings`, `frameworks`, `hermes`, `summary` with zero-length values. Store details contain an `error` key in both reports. |

### Observed shapes, evidence and mappings

- **Scorecard.** `appsec` has 13 keys in both snapshots: `app_name`, `file_name`, `hash`, `icon_path`, `version_name` (strings), `security_score`, `total_trackers`, `trackers` (integers), and `high`, `warning`, `info`, `secure`, `hotspot` (arrays). Observed populated finding objects have `description`, `section`, `title` strings. Severity comes from array membership. The Info arrays were empty. Counts can differ from analyzer tables because the scorecard is a separate dashboard projection.
- **Configuration evidence.** Permission values expose `description`, `info`, `status`. Certificate evidence is a multiline `certificate_info` string plus finding tuples. Manifest evidence includes rules and component arrays. Network evidence includes scope arrays. These are available to a future inspector but the supplied UI does not create reliable row-level links.
- **Code and native evidence.** Rule-file, API-file, behaviour-file and permission-location consumers exist, with empty observed mappings for this dataset. Android native objects carry structured checks as detailed in Binary / NDK. For APKID only indicator labels/counts were retained in this audit. Native strings appeared as objects, with values deliberately omitted here. The resource file list and extracted tree exist locally for both APKs. No decompiled-code source location dataset was established by this sample.
- **References and remediation.** No populated CWE, OWASP, MASVS, CVSS, structured remediation or structured evidence keys were found in the inspected Android reports. The Code Analysis adapter reads nonempty `metadata.cwe`, `metadata.owasp-mobile`, `metadata.masvs` if supplied. The project findings mapper can accept `owasp`, rule IDs, file/path, numeric line, and remediation when present. The installed MobSF Android HTTP views also reference `average_cvss`, but the MobiQube scan engine directly calls the analysis task and observed snapshots do not contain it. Neither the presence of an optional reader nor the existence of an upstream web-view field guarantees the direct report contains those values. Do not convert descriptive text into verified standards or assume CVSS values.
- **Icons and files.** `icon_path` is present and nonempty for both reports, with a PNG basename matching a file under the local MobSF downloads directory. Overview tries a bounded scaled local image read for PNG, JPG and WebP inside the workspace, with an Android fallback. The report stores path strings instead of embedding image bytes. Files are separately associated with the hash-based extraction directory. A portable report JSON can retain metadata and paths while losing previewable artifacts.
- **Scan metadata.** The Android report has `hash`, `file_name`, type and analyzer version. Per-run ID, target ID, status, created time and report reference are project records, independent of raw JSON. The observed demo project has three successful SAST entries and separate source-analysis entries. SAST history appropriately filters by target ID, engine and snapshot presence. A local example is `scan-003` at `2026-12-02T21:40:53+00:00`. The Overview selector formats dates as day/month/year, hours/minutes and scan ID without displaying the timezone. The implementation stores UTC, and the selector currently formats the stored date rather than explicitly converting it.

[In-process adapter](../src/mobiqube/mobsf_direct.py#L81) · [Cache and scorecard](../src/mobiqube/engines/sast.py#L358) · [Code mappings](../src/mobiqube/gui/sast_view.py#L1032) · [Project finding mapping](../src/mobiqube/gui/main.py#L468) · [Project scan metadata](../src/mobiqube/projects.py#L124).

## 5. Shared components and boundaries

| Component | Current implementation | Reuse and proposed improvement |
|---|---|---|
| Analysis tables | Implemented `_Table` and shared severity/style helpers. All 20 report tables use the same widget class. Raw JSON, Files and Overview use different views. | Reuse interaction and styling conventions. Move high-volume data to typed models and proxy filters. Keep severity sorting semantic, and sort counts/sizes numerically. |
| Details inspector | Partial shared row inspector in the report splitter. It formats the current table cells as plain text and displays only after selection. | Reuse the splitter and visibility behavior. Bind the inspector to the original record so it can show evidence, paragraphs, original values and validated links. |
| Metadata views | Overview has reusable patterns in `_overview_label`, structured rows and a collapsible hash panel. Applications rows are constructed separately. There is no generic metadata renderer. | Reuse selectable labels for identity and certificate information. Define an optional-value convention shared across page families. |
| Code and XML preview | Files decodes supported AXML and displays Unicode text. The project source preview is a separate path-limited plain text view. Syntax highlighting, editor navigation and structured XML trees are absent in these APK views. | Reuse read-only preview plumbing. Add specialized read-only viewers with line/column, find and validated source links where available. |
| Hex preview | Backend renders offset/hex/ASCII text with fixed limits; frontend reuses the Files text view. | Reuse output as fallback. A true hex view would need byte selection, offsets, bounded paging, and explicit truncation. |
| JSON preview | Raw JSON uses read-only plain text, and the standalone report dialog uses `OutputPane`. No JSON-specific model or syntax highlighter is wired. | Share one structured/raw JSON component with scoped query and copy-path support. Defer formatting until opened. |
| File explorer | Files builds a separate `QTreeWidget` from every entry. The global Explorer is for project targets/source files, with its own traversal. | Share interaction conventions and keyboard access. Keep data providers distinct and use lazy children for large package inventories. |
| Search/filter | `table_tools.SearchBar` and `filter_table` are implemented and used elsewhere, e.g. project Findings and Activity. APK rows use the copy helper only. | Reuse for modest datasets, then use model/proxy-based matching for Strings, Files and large findings sets. Keep a visible clear action and match counts. |
| Export and clipboard | Shared table menu copies rows. The File menu gates selected-report PDF/JSON export. Engine cache JSON export and recent/delete operations exist through the engine registry, with no matching APK management UI. | Keep report export global and visibly scoped. Distinguish clipboard rows, complete JSON and scorecard PDF. Do not imply a PDF includes every analyzer section. |
| Empty states | Applications has an implemented empty view. Overview has a pre-analysis state and error/run log. Most analysis sections use empty tables without explanation, including when an analyzer field is present but empty. | Use a compact shared presentation for unavailable, empty, failed to load and loading. Distinguish these from analyzer coverage only when evidence exists. |

[View components](../src/mobiqube/gui/sast_view.py) · [Table helpers](../src/mobiqube/gui/table_tools.py) · [Themes and severity](../src/mobiqube/gui/theme.py) · [Project Findings search](../src/mobiqube/gui/findings_view.py) · [Standalone previews](../src/mobiqube/gui/main.py#L330) · [Engine exports and cache operations](../src/mobiqube/engines/sast.py#L455).

## 6. APK identity, scan lifecycle and report integrity

### Verified data flow

1. **Import and identity.** The project store holds multiple target records. Import into an existing project normalizes the path and avoids adding the same kind and resolved path again through the picker. File size and SHA256 are captured when a file is available. A target has an ID distinct from its filename or package name. Direct open/drag-and-drop has its own project-linking route. Applications is selected by default; opening the project does not automatically choose the first APK. [Project add and direct open](../src/mobiqube/gui/main.py#L1033) · [Target normalization](../src/mobiqube/projects.py#L374).
2. **Selection.** The sidebar opens a package by path, and the view derives `_target_context = (project_id, normalized_path)`. A context change invalidates pending history, clears the loaded report and hash, resets Overview and rebuilds history for the matching target ID. Sidebar groups are remembered by active path and heading. Package and scan changes select Overview. The view does not persist a last selected report section per APK and scan. Returning to Applications hides detail; reopening a currently retained package can reuse its loaded snapshot. [Package navigation](../src/mobiqube/gui/workspace_sidebar.py#L166) · [Target refresh](../src/mobiqube/gui/sast_view.py#L672).
3. **Scan.** Analyze runs explicitly through a worker and captures project ID, path and target ID at submission. If history exists, the engine receives its rescan flag. The in-process adapter prepares MobSF/Django, checks file/type, then obtains Android or iOS output and attempts dashboard construction. The desktop analysis log reports phases and errors. A successful desktop scan is persisted to the originally selected project/target even if the user switches, and only populates the individual view when its context still matches. The existing implementation serializes desktop scan start with one `_running` flag for the APK view. [Desktop execution](../src/mobiqube/gui/sast_view.py#L764) · [Worker](../src/mobiqube/gui/worker.py) · [Direct analyzer](../src/mobiqube/mobsf_direct.py).
4. **Two report stores.** The engine writes one mutable cache JSON per content hash under the configured reports directory. The desktop reads that result, then persists a per-run copy at `scans/<scan-id>.json` within the project and links that relative path to its `ScanRecord.target_id`. New desktop runs bypass legacy per-target hash deduplication; rescan creates another history item even if binary content matches. Scan records and findings are written separately. The project store supersedes previous active target findings and upserts finding IDs; historic raw reports are the source for older result views. [Engine cache](../src/mobiqube/engines/sast.py#L360) · [Project recording](../src/mobiqube/gui/main.py#L468) · [Scan and finding storage](../src/mobiqube/projects.py#L486).
5. **History.** The history selector reads the chosen project-relative report path after containment validation. The callback compares an identity token so an old async read does not replace a newer requested report. The selected combo entry is committed after the load succeeds. Populating a report updates the scorecard, every table, the file tree and the full raw JSON, then selects Overview and refreshes navigation. Both history and export originate in the loaded snapshot; preview still uses a separate extraction tree. [History and rendering](../src/mobiqube/gui/sast_view.py#L721) · [Export gating](../src/mobiqube/gui/main.py#L287).
6. **Paths outside normal history.** Explorer can open a saved report as a standalone JSON dialog, and non-JSON exports can be handed to the operating system. The app also has a report-import path that can create a project with findings. Those operations do not confer a complete APK Analysis history item for an arbitrary JSON document. [Import report](../src/mobiqube/gui/main.py#L1109) · [Open report](../src/mobiqube/gui/main.py#L1233).

### Risks and limitations to carry into the redesign

| Risk | Evidence and consequences | Proposed guardrail |
|---|---|---|
| Rapid file selections within one report | File callbacks check loaded report object identity only. A slow response for file A can replace a fast preview of selected file B within that same report. | Use request identity keyed by project, target, scan and relative path. |
| Historical JSON and current extraction assets can diverge | History snapshots are per execution; extracted bytes and often icons are resolved by content hash/workspace. Missing, overwritten, moved, or regenerated artifacts can leave an old report without matching previewable files. | Model artifact availability and provenance separately. Keep the historical snapshot readable if artifacts are unavailable. |
| Path is part of view identity | Path normalization is used for lookup; persisted target ID is the scan association. A replaced file at the same path can keep historical results on the same target. The UI does not verify the stored SHA256 against the current file at history-open time. | Show historical scan identity and distinguish current file from original report when a mismatch is known. |
| History requested during another scan | `_load_history` returns while `_running` is true. Opening another APK during a scan can leave its report absent until history is selected again or another load is triggered. | Decouple read-only snapshot loading from scan submission state and show when data is loading. |
| Submitting scan then re-reading mutable hash cache | The desktop obtains a summary and then calls the engine report loader using the hash. The GUI prevents duplicate local submissions, but cache identity alone does not encode the run, and cache writes are direct. This is a potential concurrent-writer/partial-read concern, not a locally observed misassociation. | Keep execution results and snapshot writes tied to a single immutable run identity. |
| Structured data is projected eagerly | `_populate` processes all report tables, creates all file nodes, and serializes the whole JSON on the UI callback. Each table creates an item per cell. Original records are not attached to table rows. Large inputs can lead to pauses and inflate memory; no latency benchmark was performed. | Make section rendering lazy and incremental; use typed models and retain a single original record identity. |
| Missing analyzer data and format variants | Presence-based section admission treats a present empty object as available. Several adapters assume specific types and would not gracefully handle a different nonempty shape. Example: the Firebase row mismatch already occurs locally; another code-level risk is unguarded per-entry dict method calls in several adapters. | Normalize known variants, report malformed sections separately, and distinguish absent, empty and failed reads. |
| Persisted summary provenance | Project recording writes `tool_version` from `app_version`, whereas local analyzer version is in report `version`. Those observed reports do not have `app_version`. | Define provenance fields from verified sources before displaying any analyzer version taken from the project index. |

## 7. Redesign order and design rules

1. **Correctness before layout.** Carry a single selected project, target, scan and optional artifact identity through each view. Preserve raw values and source lineage alongside typed display fields. Validate the observed Firebase shape and the missing SBOM projection first. Make coverage claims only where supported.
2. **Use four compact view families.** Keep Applications as a list and Overview as structured metadata. Use table/inspector layouts for flat findings and inventories. Use master-detail when a row represents a rule, library, permission map or other nested evidence. Use specialized viewers for files, XML, hex and JSON.
3. **Keep the workspace predictable.** Retain the sidebar groups and central tab. Make the current APK and scan visible, keep selection and actions keyboard-accessible, and use light/dark theme tokens. Preserve the distinction between reading a report and running an analysis. Keep report export in File and context-specific clipboard actions on the source view.
4. **Establish presentation rules for empty and sensitive data.** Show compact, specific empty states with counts when supported. Never substitute a fabricated severity, coverage or compliance assertion. Mask potential secrets by default in a redesigned display and require deliberate reveal/copy. A full raw JSON export still warrants clear scope and handling.
5. **Prioritize evidence and performance.** Deliver validated links from findings to file/rule details before adding decorative metrics. Defer large sections, use consistent per-section search/filter affordances and use request identity for previews. Evaluate with both observed APKs, plus representative populated Code Analysis/API/NIAP/Perm Mapping/SBOM cases and a real IPA report when available.

### Verification limits

The repository has tests covering registered SAST tabs, fixture table rendering, severity ordering, APK drag/drop, project and selected APK history isolation, sidebar expansion, and metadata/hash updates on history changes. File and workflow tests include environment-dependent examples. Their existence informed this audit; this task did not execute the suite or launch a scan. Local data validates only the observed Android payloads and the noted omissions. Empty fields and backend adapters are marked accordingly throughout. [GUI tests](../tests/test_gui.py) · [File viewer tests](../tests/test_file_viewer.py) · [Workflow tests](../tests/test_workflow.py).
