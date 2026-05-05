# QRadar CTI Sync

QRadar CTI Sync is a Python application for managing CTI-owned QRadar reference sets. It collects IOC data from selected threat intelligence feeds, normalizes IP and domain indicators, lets operators review and tune reference-set rules in a web UI, and writes approved results into QRadar reference sets or a local file.

## Features

- Interactive setup wizard for QRadar and feed configuration
- Local web UI for feed selection, IOC preview, and publish threshold tuning
- Reference set management view for high/medium confidence IP and domain sets
- Current reference set value inspection and manual value deletion
- QRadar-backed manual refresh and configurable auto-refresh for managed reference sets
- Search/filter for visible reference set values
- Rule creation, per-rule editing, and rule deletion from the web UI
- Built-in support for common open CTI feeds
- IOC normalization, deduplication, and basic confidence scoring
- Multiple publish rules for source-specific routing, confidence bands, and separate IP/domain reference sets
- Multiple QRadar targets, selected per publish rule
- Automatic reference set creation for IP and domain sets
- Optional local file output for testing without QRadar
- Stateful sync loop with dry-run support

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
python -m qradar_cti_sync init
python -m qradar_cti_sync web --config config\qradar_cti_sync.json
python -m qradar_cti_sync run --config config\qradar_cti_sync.json --once
```

Open `http://127.0.0.1:8080` after starting the web UI. Use Reference Sets to review the CTI-owned sets produced by enabled rules, manually refresh QRadar state, search current values, and remove individual values. Use Rules to name reference sets before first publish and define high/medium confidence IP or domain sets. Use Preview feeds to inspect unique versus publishable indicators before writing to file or QRadar.

## Built-in Sources

- `abuse_ch_feodo_ip_blocklist`
- `abuse_ch_sslbl_ip_blocklist`
- `abuse_ch_urlhaus_online`
- `openphish_feed`

## Example Config

- Copy [config/qradar_cti_sync.example.json](/C:/CodexProje/qradar-cti-sync/config/qradar_cti_sync.example.json) to `config/qradar_cti_sync.json` and replace the QRadar token.
- Or generate a new config with `python -m qradar_cti_sync init`.

## Notes

- The app uses the QRadar REST API under `/api/reference_data`.
- Reference sets are created with `POST /reference_data/sets`.
- Indicators are added with `POST /reference_data/sets/{name}`.
- For offline or pre-QRadar testing, set `publish_mode` to `file` and review the generated text file.
- `publish_rules` control which indicators become publishable. Each rule can define IOC type, reference set, QRadar target, minimum confidence, minimum source matches, and optional source scope.
- IBM documents the required create parameters (`name`, `element_type`, optional TTL settings) and set updates via the REST API documentation and admin guides:
  - https://www.ibm.com/docs/SS42VS_7.4/com.ibm.qradar.doc/t_qradar_adm_create_ref_data_collection_api.html
  - https://www.ibm.com/docs/sv/SS42VS_7.4/com.ibm.qradar.doc/t_qradar_ug_assets_using_restful_api.html
