# Next Steps

## Immediate

1. Create a new private GitHub repository for this project.
2. Add the remote and push `main`.
3. Clone it on the target machine.
4. Run unit tests.
5. Prepare a real `config/qradar_cti_sync.json`.
6. Run a dry-run sync.
7. Run a controlled real sync into test reference sets.

## After First End-to-End Test

1. Add feed health monitoring and stale-source reporting.
2. Add a richer scoring model based on multiple source hits and recency.
3. Add whitelist support for known benign domains and infrastructure.
4. Consider bulk upload support if QRadar API behavior is confirmed in the target environment.
5. Add structured logging for scheduler runs.
