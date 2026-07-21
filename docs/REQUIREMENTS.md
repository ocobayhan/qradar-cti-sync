# Requirements

## Functional

- Provide an application that runs on Windows/Linux and collects IOC data from selected CTI sources.
- Provide a local web interface for managing CTI-owned QRadar reference sets, selecting CTI sources, reviewing collected IP/domain indicators, and tuning publish rules.
- Ask the operator for QRadar API connection details and selected threat intelligence sources during initialization.
- Allow QRadar and source settings to be edited from the web interface.
- Support scheduled synchronization at configurable intervals.
- Normalize indicators into IP and domain types before publishing.
- Deduplicate indicators gathered from multiple feeds.
- Allow multiple publish rules, each with its own IOC type, confidence threshold, source-match threshold, source scope, QRadar target, and reference set name.
- Allow source-specific rules so a trusted feed can be published directly without requiring agreement from other feeds.
- Support separate reference sets for different confidence bands, such as medium-confidence and high-confidence IP/domain lists.
- Show managed reference sets as first-class objects with their IOC type, target QRadar, confidence band, source-match requirement, and feed scope.
- Show operator-facing readiness and safety status for targets, sources, rules, scheduler state, locked reference sets, and draft reference sets.
- Show current values in each managed reference set.
- Read managed reference set contents from QRadar in QRadar publish mode, with an explicit manual refresh action.
- Auto-refresh the open reference set view at a configurable interval, defaulting to 30 minutes.
- Allow operators to search/filter visible reference set values by IP, domain, or source.
- Allow operators to manually delete individual values from managed reference sets.
- Allow operators to manually add IP/domain values to managed reference sets, validating the value type against the rule.
- Allow operators to create, edit, disable, and delete publish rules from the web interface.
- Require a reference set name when creating a new publish rule so the set is named before first publish.
- Lock QRadar reference set lifecycle fields after creation: reference set name, IOC type, TTL, and timeout type must not be editable once the set is known to exist.
- Support multiple QRadar targets so the same application can publish selected rule outputs to different QRadar instances.
- Show unique and publishable indicator counts before QRadar synchronization.
- Show IP and domain indicators in separate preview tabs.
- Show how many CTI sources reported each previewed IP or domain indicator.
- Show the exact publish scope before publishing, including rule, reference set, IOC type, target, threshold, and lifecycle state.
- Require an explicit UI confirmation before sending preview output to QRadar.
- Write IP indicators into a configurable QRadar IP reference set.
- Write domain indicators into a configurable QRadar ALN reference set.
- Create missing reference sets automatically.
- Support dry-run execution without writing to QRadar.
- Support a local file publish mode for environments where QRadar is not yet available.
- Allow web-driven file publishing so CTI selection rules can be validated before QRadar access exists.
- Persist configuration and last run metadata locally.
- Allow each configured source to have its own refresh interval.
- Migrate older local configs to include newly introduced built-in CTI sources with default source settings.
- Default scheduled feed synchronization to 600 seconds while allowing the operator to tune it.
- Keep automatic background sync/publish disabled by default; the operator must explicitly enable the scheduler from the web interface.

## Non-Functional

- Keep dependencies minimal and use standard Python packaging.
- Use explainable scoring and filtering rules; no opaque ML logic.
- Avoid publishing private, loopback, reserved, or malformed indicators.
- Fail one source independently without aborting the entire sync cycle.
