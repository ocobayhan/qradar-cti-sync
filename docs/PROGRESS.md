# Progress

## 2026-03-11

- Created initial `qradar-cti-sync` project skeleton in `C:\CodexProje\qradar-cti-sync`.
- Defined the first implementation scope: interactive CLI, feed collection, normalization, scoring, QRadar reference set sync.
- Confirmed current IBM QRadar documentation for reference set creation and item insertion through the REST API.
- Implemented the CLI commands `init`, `run`, and `list-sources`.
- Added built-in collectors for Feodo, SSLBL, URLhaus, and OpenPhish feeds.
- Implemented normalization, deduplication, confidence filtering, source-level intervals, local run state, and QRadar reference set publishing.
- Added unit tests and verified them successfully with `python -m unittest discover -s tests -v`.
- Added handoff documentation for moving the project into a new private GitHub repository and running it in a new environment.
- Added a file publish mode so IOC output can be tested locally before QRadar is available.

## 2026-05-04

- Added separate IP and domain minimum-source-match thresholds before publishing.
- Added a local web UI for selecting CTI sources, editing QRadar/file output settings, previewing collected IOC feeds, and publishing filtered indicators to a local file.
- Updated CLI with `web` command for starting the browser-based CTI feed manager.
- Added tests for source-match filtering and web preview publishability.
- Restyled the web UI into a dark command-center layout with sidebar navigation and separated screens for overview, sources, rules, publishing, and preview.
- Replaced global publish thresholds with multiple publish rules that can target different reference sets, confidence bands, source scopes, IOC types, and QRadar targets.

## 2026-05-05

- Reoriented the web UI around managed QRadar reference sets instead of only CTI feed selection.
- Added a Reference Sets screen that lists enabled publish rules as managed reference sets, including IOC type, confidence band, target QRadar, source-match threshold, and feed scope.
- Added reference set content viewing for local file publish mode and QRadar publish mode.
- Added manual deletion of individual reference set values from the web UI; local file mode rewrites the matching file section, and QRadar mode calls the reference set value delete API.
- Made the Rules screen clearer by splitting each rule into reference set identity and publish condition sections.
- Added unit coverage for local reference set content loading and manual deletion.
- Reworked the Rules screen into a tabbed rule editor so each managed reference set is edited independently.
- Added UI actions for creating a named reference set rule before first publish, saving one rule, and deleting a rule from configuration.
- Added manual refresh and configurable 30-minute auto-refresh for the Reference Sets screen.
- Added a search field for filtering visible IP/domain/source values in the selected reference set.
- Added a web action for publishing preview results to QRadar, using each rule's configured QRadar target.
- Changed the default feed synchronization interval for new configs to 600 seconds.
