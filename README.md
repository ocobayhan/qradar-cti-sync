# QRadar CTI Sync

QRadar CTI Sync is a Python application for managing CTI-owned QRadar reference sets. It collects IOC data from selected threat intelligence feeds, normalizes IP and domain indicators, lets operators review and tune reference-set rules in a web UI, and writes approved results into QRadar reference sets or a local file.

## Features

- Interactive setup wizard for QRadar and feed configuration
- Local web UI for feed selection, IOC preview, and publish threshold tuning
- Reference set management view for high/medium confidence IP and domain sets
- Current reference set value inspection and manual value deletion
- Manual IP/domain insertion into managed reference sets
- QRadar-backed manual refresh and configurable auto-refresh for managed reference sets
- Overview runbook and operational safety status for day-to-day use
- Search/filter for visible reference set values
- Rule creation, per-rule editing, and rule deletion from the web UI
- Lifecycle lock for created QRadar reference sets: name, IOC type, TTL, and timeout type are set once
- Preview tabs for IP and domain indicators, showing CTI source overlap per indicator
- Publish scope review and explicit QRadar publish confirmation before writes
- Built-in support for common open CTI feeds
- IOC normalization, deduplication, and basic confidence scoring
- Multiple publish rules for source-specific routing, confidence bands, and separate IP/domain reference sets
- Multiple QRadar targets, selected per publish rule
- Automatic reference set creation for IP and domain sets
- Optional local file output for testing without QRadar
- Operator-enabled scheduler with dry-run support; opening the web UI does not start QRadar writes by itself
- Username + password admin login, append-only audit log of every login and config/publish action
- Docker deployment with daily, auto-pruned config backups

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
python -m qradar_cti_sync init
python -m qradar_cti_sync web --config config\qradar_cti_sync.json
python -m qradar_cti_sync run --config config\qradar_cti_sync.json --once
```

Open `http://127.0.0.1:8080` after starting the web UI. Use Reference Sets to review the CTI-owned sets produced by enabled rules, manually refresh QRadar state, search current values, and remove individual values. Use Rules to name reference sets before first publish and define high/medium confidence IP or domain sets. Use Preview feeds to inspect unique versus publishable indicators before writing to file or QRadar.

Automatic background sync/publish is disabled by default. Enable it from Rules > Scheduler baseline only after the QRadar targets and reference set rules are ready.

## Docker

```bash
cp .env.example .env   # fill in a real UI username/password
docker compose up -d --build
```

Open `http://localhost:8080` (or `$QRADAR_CTI_SYNC_PORT` if you changed it in `.env`). Config, state, and daily config backups persist in three Docker named volumes (`qradar_cti_config`, `qradar_cti_state`, `qradar_cti_backups`) — they survive `docker compose down` and routine `docker system prune` as long as you don't pass `-v`/`--volumes`. There's no config file baked into the image; configure QRadar targets and rules through the web UI on first run (Gelişmiş > QRadar hedefleri), the same as a local install.

Config backups run once a day inside the container (`QRADAR_CTI_SYNC_BACKUP_ENABLED=1`, set by default in `docker-compose.yml`), keeping the newest 30 timestamped copies under `/app/backups`. Backups are off by default outside Docker (a plain local `qradar-cti-sync web` run won't create a `backups/` folder unless you set the env var yourself).

## Built-in Sources

IP feeds:
- `cins_army_badguys`
- `abuse_ch_feodo_ip_blocklist`
- `stamparm_ipsum`
- `firehol_level1`
- `firehol_level2`
- `firehol_webserver`
- `firehol_abusers_1d`
- `blocklist_de_all`
- `spamhaus_drop`
- `emerging_threats_compromised`
- `binary_defense_banlist`
- `isc_tor_exit_nodes`
- `isc_bots`
- `dshield_block_list`
- `alienvault_reputation`
- `tor_project_exit_nodes`
- `greensnow_blocklist`
- `turris_sentinel_greylist`

Domain/URL feeds:
- `abuse_ch_urlhaus_online`
- `openphish_feed`
- `phishstats`
- `phishing_database` (large — hundreds of thousands of entries; see the publish-scope warning in the web UI before enabling a rule with a low confidence threshold against it)
- `malware_filter_phishing`
- `usom_tr_api` (Turkish national CERT; paginated JSON API)

Mixed IP/domain:
- `abuse_ch_threatfox` (recent IOCs, dropped hashes only)

Run `python -m qradar_cti_sync list-sources` for the current catalog with URLs, since this list can drift — it's illustrative, the code is the source of truth. Custom feeds (any URL, added from the web UI's Sources tab) supplement this catalog without needing a code change.

## Example Config

- Copy [config/qradar_cti_sync.example.json](/C:/CodexProje/qradar-cti-sync/config/qradar_cti_sync.example.json) to `config/qradar_cti_sync.json` and replace the QRadar token.
- Or generate a new config with `python -m qradar_cti_sync init`.

## Notes

- The app uses the QRadar REST API under `/api/reference_data`.
- Reference sets are created with `POST /reference_data/sets`.
- Indicators are added with `POST /reference_data/sets/{name}`.
- For offline or pre-QRadar testing, set `publish_mode` to `file` and review the generated text file.
- `publish_rules` control which indicators become publishable. Each rule can define IOC type, reference set, QRadar target, minimum confidence, minimum source matches, and optional source scope.
- After a QRadar publish or successful QRadar refresh confirms a managed reference set exists, the UI preserves the reference set lifecycle fields and only allows operational rule tuning.
- IBM documents the required create parameters (`name`, `element_type`, optional TTL settings) and set updates via the REST API documentation and admin guides:
  - https://www.ibm.com/docs/SS42VS_7.4/com.ibm.qradar.doc/t_qradar_adm_create_ref_data_collection_api.html
  - https://www.ibm.com/docs/sv/SS42VS_7.4/com.ibm.qradar.doc/t_qradar_ug_assets_using_restful_api.html
