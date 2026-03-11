# QRadar CTI Sync Handoff

## Purpose

This project is a standalone Python CLI application that:

- asks the operator for QRadar API connection details and feed choices
- pulls IOC data from selected CTI feeds on an interval
- normalizes and deduplicates IP and domain indicators
- writes the final values into QRadar reference sets

The intended runtime is a machine that can reach:

- the public CTI feed URLs
- the target QRadar REST API

## Current Scope

Implemented commands:

- `python -m qradar_cti_sync init`
- `python -m qradar_cti_sync run --config config/qradar_cti_sync.json --once`
- `python -m qradar_cti_sync run --config config/qradar_cti_sync.json`
- `python -m qradar_cti_sync list-sources`

Implemented capabilities:

- interactive config generation
- local JSON config loading/saving
- IOC normalization for public IPs and domains
- deduplication across sources
- confidence threshold filtering
- source-specific refresh intervals
- local run state in `state/last_run.json`
- automatic QRadar reference set creation
- QRadar reference set insertion for IP and domain values

## Built-in Sources

- `abuse_ch_feodo_ip_blocklist`
- `abuse_ch_sslbl_ip_blocklist`
- `abuse_ch_urlhaus_online`
- `openphish_feed`

Notes:

- URL-based feeds are normalized down to domains before publishing.
- Private, loopback, reserved, multicast, unspecified, and malformed IPs are dropped.
- Invalid domains are dropped.

## QRadar Expectations

The code assumes QRadar REST API access with:

- base URL like `https://qradar.example.local`
- SEC token
- API version header, default `16.0`

Reference set behavior:

- IP IOC set uses `element_type=IP`
- domain IOC set uses `element_type=ALN`
- missing sets are created automatically
- values are inserted one-by-one through the reference set API

Main implementation files:

- [src/qradar_cti_sync/cli.py](/C:/CodexProje/qradar-cti-sync/src/qradar_cti_sync/cli.py)
- [src/qradar_cti_sync/config.py](/C:/CodexProje/qradar-cti-sync/src/qradar_cti_sync/config.py)
- [src/qradar_cti_sync/sources.py](/C:/CodexProje/qradar-cti-sync/src/qradar_cti_sync/sources.py)
- [src/qradar_cti_sync/normalizers.py](/C:/CodexProje/qradar-cti-sync/src/qradar_cti_sync/normalizers.py)
- [src/qradar_cti_sync/qradar.py](/C:/CodexProje/qradar-cti-sync/src/qradar_cti_sync/qradar.py)
- [src/qradar_cti_sync/sync.py](/C:/CodexProje/qradar-cti-sync/src/qradar_cti_sync/sync.py)

## Previous Design Notes To Remember

These came from the earlier CTI planning session and should remain the guiding direction:

- Keep the first version simple and explainable.
- Prefer rule-based confidence scoring, not ML.
- Low false positives matter more than volume.
- Use whitelist/sanity filtering before publication.
- Feed freshness and stale-source detection should be part of the next phase.
- Future direction may include stronger scoring, TTL tuning, and enrichment-backed confidence.

Earlier agreed confidence direction:

- `>=80`: high confidence
- `60-79`: medium confidence
- `<60`: drop or watchlist only

The current app implements the minimum publish threshold, but not the full scoring engine yet.

## New Environment Setup

Recommended on the target machine:

1. Install Python `3.11+`.
2. Clone the repository.
3. Create a virtual environment.
4. Run unit tests.
5. Generate a real config or copy the example config.
6. Test a dry run first.
7. Test a real QRadar write with controlled reference sets.

Suggested commands:

```powershell
git clone <PRIVATE_REPO_URL>
cd qradar-cti-sync
python -m venv .venv
.venv\Scripts\Activate.ps1
$env:PYTHONPATH='src'
python -m unittest discover -s tests -v
python -m qradar_cti_sync list-sources
python -m qradar_cti_sync init
python -m qradar_cti_sync run --config config\qradar_cti_sync.json --once --dry-run
python -m qradar_cti_sync run --config config\qradar_cti_sync.json --once
```

Ready-made local file test config:

- [config/local_file_test.json](/C:/CodexProje/qradar-cti-sync/config/local_file_test.json)
- This config uses `publish_mode=file`, so live feed results are written to `state/published_iocs.txt` instead of QRadar.

Linux variant:

```bash
git clone <PRIVATE_REPO_URL>
cd qradar-cti-sync
python3 -m venv .venv
source .venv/bin/activate
export PYTHONPATH=src
python -m unittest discover -s tests -v
python -m qradar_cti_sync list-sources
python -m qradar_cti_sync init
python -m qradar_cti_sync run --config config/qradar_cti_sync.json --once --dry-run
python -m qradar_cti_sync run --config config/qradar_cti_sync.json --once
```

## First Real Test Plan

Use a safe rollout order:

1. Run unit tests.
2. Create temporary QRadar reference sets, not production sets.
3. Start with `--dry-run`.
4. Run `--once` with only one IP feed and one domain feed selected.
5. Verify resulting counts in `state/last_run.json`.
6. Verify reference set contents directly in QRadar.
7. Only then enable scheduler mode without `--once`.

## Known Gaps

- No full confidence scoring engine yet beyond source weights and minimum threshold.
- No bulk insert optimization yet; current implementation inserts values one-by-one.
- No Ubuntu VM execution was performed in this workspace.
- No live QRadar integration test was run here because credentials and reachability were not available.
- No GitHub remote is configured yet in this local copy.

## GitHub Private Repo Handoff

To publish this project into a new private GitHub repository from a machine that has GitHub access:

```powershell
git remote add origin <PRIVATE_GITHUB_REPO_URL>
git branch -M main
git push -u origin main
```

If you create the private repo on GitHub first, use that URL above.

## Session State

What has already been completed in this workspace:

- initial project scaffold created
- CLI implemented
- feed collectors implemented
- normalization implemented
- scheduler loop implemented
- QRadar client implemented
- docs updated
- tests passing locally

Existing commits:

- `f32c42c` `Add initial QRadar CTI sync CLI`
- `9917027` `Add example config`
