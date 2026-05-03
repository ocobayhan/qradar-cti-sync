# Next Steps

## Immediate

1. Run the web UI with `python -m qradar_cti_sync web --config config/qradar_cti_sync.json`.
2. Select the target CTI sources and tune IP/domain source-match thresholds.
3. Preview collected indicators and validate source errors/counts.
4. Publish to local file mode and review `state/published_iocs.txt`.
5. Prepare a real `config/qradar_cti_sync.json`.
6. Run a dry-run sync.
7. Run a controlled real sync into test reference sets.

## After First End-to-End Test

1. Add feed health monitoring and stale-source reporting.
2. Add a richer scoring model based on multiple source hits and recency.
3. Add whitelist support for known benign domains and infrastructure.
4. Consider bulk upload support if QRadar API behavior is confirmed in the target environment.
5. Add structured logging for scheduler runs.
