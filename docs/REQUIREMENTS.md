# Requirements

## Functional

- Provide an application that runs on Windows/Linux and collects IOC data from selected CTI sources.
- Provide a local web interface for selecting CTI sources, reviewing collected IP/domain indicators, and tuning publish rules.
- Ask the operator for QRadar API connection details and selected threat intelligence sources during initialization.
- Allow QRadar and source settings to be edited from the web interface.
- Support scheduled synchronization at configurable intervals.
- Normalize indicators into IP and domain types before publishing.
- Deduplicate indicators gathered from multiple feeds.
- Allow separate IP and domain publish thresholds based on how many selected sources contain the same indicator.
- Show unique and publishable indicator counts before QRadar synchronization.
- Write IP indicators into a configurable QRadar IP reference set.
- Write domain indicators into a configurable QRadar ALN reference set.
- Create missing reference sets automatically.
- Support dry-run execution without writing to QRadar.
- Support a local file publish mode for environments where QRadar is not yet available.
- Allow web-driven file publishing so CTI selection rules can be validated before QRadar access exists.
- Persist configuration and last run metadata locally.
- Allow each configured source to have its own refresh interval.

## Non-Functional

- Keep dependencies minimal and use standard Python packaging.
- Use explainable scoring and filtering rules; no opaque ML logic.
- Avoid publishing private, loopback, reserved, or malformed indicators.
- Fail one source independently without aborting the entire sync cycle.
