# CRE Comparator test fixtures

`rules_list.json`, `rule_detail.json`, and `building_blocks_list.json` reflect
the **confirmed** field shapes of QRadar's Analytics API, checked against
IBM's official QRadar REST API documentation
(v17.0: https://ibmsecuritydocs.github.io/qradar_api_17.0/) for all three
relevant operations: `GET /analytics/rules`, `GET /analytics/rules/{id}`,
and `POST /analytics/rules/{id}` (and the equivalent `building_blocks`
endpoints, which mirror the same shape with `building_block_type` in place
of `type`).

Confirmed field list: `id`, `name`, `type` (or `building_block_type`),
`enabled`, `owner`, `origin`, `base_capacity`, `base_host_id`,
`average_capacity`, `capacity_timestamp`, `identifier`,
`linked_rule_identifier`, `creation_date`, `modification_date`.

**Confirmed absent**: no field on any of these three operations represents
the rule's actual test/condition/logic definitions -- this isn't a gap in
the fixtures, it's a real boundary of QRadar's public REST API. See the
module-level note in `qradar_analytics_client.py` and `hashing.py` for how
the collector and content hash are scoped around this.

`reference_sets_list.json` is unchanged by this -- it exercises
`/api/reference_data/sets`, an endpoint this codebase already uses
elsewhere (`qradar.py`) against real QRadar instances, not the Analytics
API these other fixtures cover.

Still not verified against a live Console: real auth-failure/rate-limit
response shapes, and whether these list endpoints paginate via
`Range`/`Content-Range` the same way `/api/reference_data/sets` does.
