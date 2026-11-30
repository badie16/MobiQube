# Workspace navigation audit

Scope covers the desktop workspace after opening a source folder or application package. This is a source inspection and design proposal. The English labels below match the rest of the application.

## 1. Existing workspace

| Area | What the code does today | Source |
| --- | --- | --- |
| Main window | Registers the existing workspace widgets, routes menus, loads targets, and owns the floating Settings and Engines windows and the Device Screen dock. | [MainWindow](../src/mobiqube/gui/main.py#L92) |
| Left Activity Bar | Project Panel toggles the left panel. The other seven buttons immediately open their destination page. Their checked state follows the active page. | [DesktopShell rail and selection](../src/mobiqube/gui/desktop_shell.py#L147) |
| Secondary sidebar | One fixed Project panel shows the current source-folder path and application-package path as target rows. Rows appear when their respective path fields are populated. There is no filesystem tree, report index, or category-specific navigation here. | [Project panel](../src/mobiqube/gui/desktop_shell.py#L77) |
| Central workspace and tabs | The hidden page stack hosts one instance of each module. Visible document tabs are keyed by page index. Reopening the same page selects its tab. Closing the last document shows the empty workspace while retaining the underlying page instances. | [WorkspacePages and document routing](../src/mobiqube/gui/desktop_shell.py#L322) |
| Target loading | Open Folder and Open APK remember the path and activate Source Scan or APK Analysis. Drag-and-drop uses the same loading routes. Each module has a single editable target path. Loading a target does not itself start a scan. | [Folder and report loading](../src/mobiqube/gui/main.py#L585) · [APK and drag-and-drop](../src/mobiqube/gui/main.py#L678) |
| Reports | Open Report reads a user-selected JSON object and opens a read-only dialog. Export controls belong to the relevant analysis views. There is no central Reports tab or project-to-artifact index. | [Open Report](../src/mobiqube/gui/main.py#L607) · [Source export](../src/mobiqube/gui/project_view.py#L236) · [APK export](../src/mobiqube/gui/sast_view.py#L406) |
| Advanced tools | Tools → Advanced Tools opens Dynamic or Devices in the editor, or opens a session tool in the lower splitter. Frida Hooks, App Data, Proxy, and Network have existing desktop controls. Runtime and Simulator expose read-only readiness information in the lower panel. The Device Screen is a separate dock and can remain visible when the lower tool changes. | [Tool registration](../src/mobiqube/gui/main.py#L146) · [SessionTools and EngineStatusPane](../src/mobiqube/gui/session_tools.py#L24) |
| Background tasks and logging | `MainWindow.submit` runs work through `Worker` on a thread pool. Labelled non-quiet tasks go into `ActivityLog`, and the right-side Notifications menu links recent failed entries to their logs. A periodic quiet refresh updates connection and device information. | [Task submission](../src/mobiqube/gui/main.py#L283) · [ActivityLog and ActivityView](../src/mobiqube/gui/activity.py#L40) · [Device refresh](../src/mobiqube/gui/main.py#L724) |
| Theme and icons | The shared Qt theme styles the rails, tabs, splitter handles, and scrollbars. Named line icons are rendered by the existing SVG renderer. | [Theme](../src/mobiqube/gui/theme.py#L143) · [Icon system](../src/mobiqube/gui/icon.py#L64) |

A document tab currently represents a **module instance**. Changing a target path within Source Scan or APK Analysis updates the existing tab title. It does not create another resource tab or reset the displayed report by itself. Sidebar links therefore need to distinguish the currently entered target from the target of the loaded result.

### Existing left Activity Bar icons

The tooltip and accessible name are set from the same string. The mapping comes from the rail construction and `primary_views`, including the internal tab named `Emulator` that is presented as **Devices**.

| Icon ID | Current tooltip/name | Current click and destination | Implementation |
| --- | --- | --- | --- |
| `folder` | Project Panel | Toggles the secondary panel. Center stays on its current page. The panel's target buttons open Source Scan or APK Analysis. | **Partial** as an Explorer. Target rows are implemented and a file tree is absent. |
| `scan` | Source Scan | Opens or activates `ProjectView`. | **Implemented** for the supported local source projects. Results, finding details, rule coverage, skipped files, and JSON export are present. |
| `cube` | APK Analysis | Opens or activates `SASTView` through the app page named `Static (SAST)` internally. | **Implemented**. Analysis, report sections, extracted-file browsing and export depend on the analysis output and environment. |
| `alert` | Findings Registry | Opens or activates `FindingsView`. | **Implemented**. The workspace registry supports filtering, adding, deleting, importing, and exporting findings. |
| `stack` | Compare | Opens or activates `CompareView`. | **Implemented** for two source scan JSON reports. The view displays comparison statuses and details. |
| `play-circle` | Dynamic (DAST) | Opens or activates `DastView`. | **Implemented** for exposed desktop options. Availability depends on the selected target and installed tools. |
| `phone` | Devices | Opens or activates `EmulatorView`. Device Screen has its own **Show Screen** action. | **Implemented**. Shows reported Android devices and emulator controls, with a separate optional screen dock. |
| `checklist` | Workflow | Opens the APK assessment landing page built by `MainWindow._tab_workflow`. Its button opens APK Analysis. | **Partial** as a workflow hub. The existing assessment runs via **One-Step Assessment** in APK Analysis. |

Sources for the icon and destination mapping are [DesktopShell](../src/mobiqube/gui/desktop_shell.py#L147) and [MainWindow](../src/mobiqube/gui/main.py#L180). Destination implementations are [ProjectView](../src/mobiqube/gui/project_view.py#L34), [SASTView](../src/mobiqube/gui/sast_view.py#L91), [FindingsView](../src/mobiqube/gui/findings_view.py#L66), [CompareView](../src/mobiqube/gui/compare_view.py#L37), [DastView](../src/mobiqube/gui/dast_view.py#L30), [EmulatorView](../src/mobiqube/gui/emulator_view.py#L60), and [Workflow landing page](../src/mobiqube/gui/main.py#L762).

The right rail has separate utilities. **Activity** (`activity`) opens `ActivityView`, **Engines** (`server`) opens its floating window, and **Notifications** (`bell`) opens recent task failures. Top-bar **Search** and **Settings** also remain separate from the eight workspace categories. [Right rail](../src/mobiqube/gui/desktop_shell.py#L170) · [Toolbar and notifications](../src/mobiqube/gui/main.py#L441)

## 2. Proposed navigation

**Activity Bar → contextual Secondary Sidebar → Main Workspace**

1. **Select a category.** Check its icon and display that category's sidebar, showing the panel again if it was collapsed. Keep the active document, its results, and the lower session tool. Category selection is a navigation event.
2. **Select a sidebar item.** Focus the relevant section of an existing tab or open the corresponding functional view. Selecting a result, device, or workflow item changes the view or selection only. Run, Scan, Analyze, Compare, and destructive commands remain explicit actions within their respective pages.
3. **Activate a document tab.** Restore that document's widget and view state. Tab activation can highlight the matching category and selected item while preserving both the document and its results. A standalone category click can still browse a different sidebar while the current document remains visible.
4. **Keep project state separate.** The active category, current source/APK targets, loaded report identity, active document, and selected session tool are separate pieces of state. None of those should be stored as a side effect of scanning or choosing another category.
5. **Reuse a matching tab.** Keep the existing module-index deduplication for singleton views. When adding artifact tabs, key them by view kind and normalized resource identity, such as a report path or an APK result's scan identifier. Until the result model can keep distinct per-target views, the desktop still has one live Source Scan and one live APK Analysis view.

The eight category icons below use existing glyph IDs. Show fixed module links when the destination exists. Show data rows only when the corresponding target, result, artifact, or device exists. A visible report or finding must remain associated with its original target even after someone edits a target field.

## 3. Category and sidebar specification

In every category, a click on the rail changes the sidebar and retains the center. The rules below describe the subsequent item selection. If the workspace has no active document, the existing empty workspace remains until a view or artifact is selected.

### Explorer

**Icon** `folder` · **Tooltip** Explore project files · **Purpose** Navigate open inputs and their identified artifacts.

```text
PROJECT
  <Open source folder>                 when a real folder is open
  <Open APK file>                      when a real APK is open
ARTIFACTS
  Scan results
    <Result linked to the open target>
  Reports
    <Known saved report linked to the open target>
```

Selecting a source root can open a read-only **Project Overview** keyed to that real folder. This is a proposed view. It should show the folder path, already available detection metadata, and matching results or artifacts. The current Source Scan engine includes detection data in its report. Navigating to Overview does not trigger detection or scanning. The root can continue opening Source Scan during an initial implementation that has yet to add Overview.

Selecting an APK activates **APK Analysis** for that file. Selecting a current result activates its existing analysis view. Selecting a known JSON report can initially reuse **Open Report** and later open a deduplicated, read-only report tab. The current JSON viewer does not support opening PDFs as tabs. Show PDF entries only if a real path is known and a supported open action is available.

Keep extracted package files in **APK Analysis → Files**. That browser is backed by the analyzed package's file list and existing file viewer. A source directory tree would require read-only enumeration of the actual source folder. Keep the root entry by itself until that feature exists. [APK file browser](../src/mobiqube/gui/sast_view.py#L274) · [Source report detection metadata](../src/mobiqube/engines/project.py#L192)

### Source Scan

**Icon** `scan` · **Tooltip** Source Scan · **Purpose** Navigate source analysis and its result sections.

```text
SOURCE ANALYSIS
  Source Scan
RESULTS
  Findings
  Rule Coverage
  Skipped Files
```

**Source Scan** activates the existing `ProjectView` with its current target and controls. Show **RESULTS** only after a matching report exists. **Findings** focuses the result table. **Rule Coverage** and **Skipped Files** select their existing lower tabs, including a legitimate empty result when the report says there were no skipped files. Expose the current report and lower tab selection through a small view interface. [Source Scan results](../src/mobiqube/gui/project_view.py#L148)

### APK Analysis

**Icon** `cube` · **Tooltip** APK Analysis · **Purpose** Navigate APK analysis and its package report.

```text
APK ANALYSIS
  APK Analysis
SUMMARY
  Overview
  Findings
CONFIGURATION
  Permissions
  Certificate
  Manifest
  Network
  Components
CODE AND BINARIES
  Code Analysis
  Binary / NDK
  API
  Strings
  Secrets
INDICATORS
  Malware Perms
  APKID
  Behaviour
  NIAP
  Perm Mapping
  Trackers
  URLs / Domains / Email
  SBOM
  iOS
FILES AND DATA
  Files
  Raw JSON
```

**APK Analysis** activates the existing `SASTView` with its current package path. Populate the report groups from the selected report and the existing section mapping. Hide unavailable groups and package-specific sections, including **iOS** for APKs. An explicitly reported empty collection, such as a report with zero findings, can retain its section and empty table. **Files** requires a report file list and **Raw JSON** requires a loaded report.

Selecting a report row activates the APK Analysis tab and selects the corresponding section in that tab. Reuse its central table and row details. Give the section navigation a single home in the contextual sidebar once it can drive the existing section mapping. [APK section definitions](../src/mobiqube/gui/sast_view.py#L189)

### Findings

**Icon** `alert` · **Tooltip** Findings Registry · **Purpose** Browse records in the workspace findings store.

```text
REGISTRY
  All Findings
SOURCES
  <Source present in the registry>
```

**All Findings** activates `FindingsView` with the workspace registry. A source item activates that same tab and applies a source filter based on the registry's actual **Source** field. This requires a specific source filter if the current generic search would also match titles or targets. Show a count only when it is derived from the loaded records. Keep add, import, delete, and report generation actions on the functional page. [Registry columns and actions](../src/mobiqube/gui/findings_view.py#L73)

### Compare

**Icon** `stack` · **Tooltip** Compare source reports · **Purpose** Navigate the current source-report comparison.

```text
COMPARISON
  Compare
INPUTS
  Baseline - <selected JSON report>
  Retest - <selected JSON report>
```

**Compare** opens or activates `CompareView`, retaining its pickers and results. **Baseline** and **Retest** appear individually when a corresponding file is selected and still exists. Selecting one focuses its existing picker. The comparison table and result details stay together in the same tab. **Compare** in the functional form starts the comparison after both reports are chosen. [CompareView](../src/mobiqube/gui/compare_view.py#L37)

### Dynamic Analysis

**Icon** `play-circle` · **Tooltip** Dynamic Analysis (DAST) · **Purpose** Navigate the existing dynamic analysis view and session tools.

```text
DYNAMIC ANALYSIS
  Dynamic (DAST)
SESSION TOOLS
  Frida Hooks
  Runtime
  App Data
  Proxy
  Network
  Simulator
```

**Dynamic (DAST)** activates `DastView` with its retained target and controls. A tool item selects the matching lower tab and leaves the current central document and any open device screen visible. Tool navigation never starts an analysis or capture. A status pane may load its existing read-only diagnostics when explicitly opened. [DastView](../src/mobiqube/gui/dast_view.py#L30) · [SessionTools](../src/mobiqube/gui/session_tools.py#L70)

### Devices

**Icon** `phone` · **Tooltip** Devices and emulator · **Purpose** Navigate connected Android devices, emulator controls, and the screen dock.

```text
DEVICES
  Device Overview
  Emulator
  Device Screen
CONNECTED
  <Reported emulator - serial and state>
  <Reported physical device - serial and state>
```

**Device Overview** activates the existing Devices page and focuses the current device list. **Emulator** focuses the emulator controls on that page. **Device Screen** opens the existing dock as an explicit action. Selecting a connected item activates the Devices page and selects the actual listed row. It can focus the matching device in an already open dock when that serial is present there. Display model names only when reported. Preserve offline and unauthorized states as read from ADB. Category selection does not start a device or change the target of an analysis. [EmulatorView device rows](../src/mobiqube/gui/emulator_view.py#L271) · [Screen dock](../src/mobiqube/gui/emulator_screen.py#L67)

### Workflow

**Icon** `checklist` · **Tooltip** Assessment workflows · **Purpose** Find the existing assessment and its recorded tasks.

```text
ASSESSMENTS
  APK Assessment
RECENT RUNS
  <Recorded One-Step assessment for the selected APK>
```

**APK Assessment** activates the current Workflow landing page. Its **Open APK Analysis** action activates the existing APK Analysis tab, where **One-Step Assessment** is available as an explicit command. **RECENT RUNS** is optional and lists only task records identifiable through the existing One-Step label and application path in its parameters. Selecting a run opens its entry in **Activity**. Link a generated report only when the recorded result carries a usable file path. [Workflow entry](../src/mobiqube/gui/main.py#L762) · [Existing assessment and task parameters](../src/mobiqube/gui/sast_view.py#L316)

## 4. Acceptance checks for the redesign

- Folder and APK opening still select their existing functional pages. Subsequent category clicks change the secondary panel and retain the selected target and open documents.
- Each of the eight icons selects its own sidebar. Changing category or selecting a navigation item makes no analysis, capture, deletion, or export request.
- Repeated selection activates the same module or identified artifact tab. Matching results stay visible and stale results never appear as artifacts of a different path.
- An APK-only workspace shows a real APK row and its available artifacts. Its analyzed package files are browsed through the report.
- Header labels, status counts, connected devices, saved report paths, and workflow runs are derived from real data. Empty data groups are absent.
- Session tools stay below the editor. Switching their tabs leaves **Devices**, the open screen dock, and running tasks intact.
- Welcome navigation, floating Settings and Engines, connection status, and Activity continue to work through existing interfaces.
