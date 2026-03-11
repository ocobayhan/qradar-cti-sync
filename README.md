# QRadar CTI Sync

QRadar CTI Sync is a Python CLI application that collects IOC data from selected threat intelligence feeds, normalizes IP and domain indicators, and writes them into QRadar reference sets on a schedule.

## Features

- Interactive setup wizard for QRadar and feed configuration
- Built-in support for common open CTI feeds
- IOC normalization, deduplication, and basic confidence scoring
- Automatic reference set creation for IP and domain sets
- Optional local file output for testing without QRadar
- Stateful sync loop with dry-run support

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
python -m qradar_cti_sync init
python -m qradar_cti_sync run --config config\qradar_cti_sync.json --once
```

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
- IBM documents the required create parameters (`name`, `element_type`, optional TTL settings) and set updates via the REST API documentation and admin guides:
  - https://www.ibm.com/docs/SS42VS_7.4/com.ibm.qradar.doc/t_qradar_adm_create_ref_data_collection_api.html
  - https://www.ibm.com/docs/sv/SS42VS_7.4/com.ibm.qradar.doc/t_qradar_ug_assets_using_restful_api.html
