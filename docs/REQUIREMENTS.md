# Requirements

## Functional

- Provide a CLI application that runs on Windows/Linux and collects IOC data from selected CTI sources.
- Ask the operator for QRadar API connection details and selected threat intelligence sources during initialization.
- Support scheduled synchronization at configurable intervals.
- Normalize indicators into IP and domain types before publishing.
- Deduplicate indicators gathered from multiple feeds.
- Write IP indicators into a configurable QRadar IP reference set.
- Write domain indicators into a configurable QRadar ALN reference set.
- Create missing reference sets automatically.
- Support dry-run execution without writing to QRadar.
- Support a local file publish mode for environments where QRadar is not yet available.
- Persist configuration and last run metadata locally.
- Allow each configured source to have its own refresh interval.

## Non-Functional

- Keep dependencies minimal and use standard Python packaging.
- Use explainable scoring and filtering rules; no opaque ML logic.
- Avoid publishing private, loopback, reserved, or malformed indicators.
- Fail one source independently without aborting the entire sync cycle.
