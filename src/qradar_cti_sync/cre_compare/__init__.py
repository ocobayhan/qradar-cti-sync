"""Multi-instance QRadar CRE rule/reference-set comparator.

Deliberately isolated from the rest of qradar_cti_sync: nothing here imports
qradar_cti_sync.models.AppConfig, .web, .qradar, .sync, or .publisher.
Exceptions, both narrow and deliberate: web.py's run_web_server() does one
opt-in thread-start of cre_compare.app (the FastAPI app, which does need
fastapi/uvicorn), and web.py directly imports several other pieces of this
package for its own "Tüm Referans Setleri" and "Kural Karşılaştırma" tabs --
qradar_analytics_client.QRadarAnalyticsClient, usecasemanager_client.
UseCaseManagerClient, collector.collect_all, and comparison.*. All of these
are safe for the base install: pure stdlib (the two HTTP clients) or stdlib
+ sqlalchemy (collector, comparison, models) -- none of them import fastapi
or uvicorn, only cre_compare.app itself does. sqlalchemy has been a base
dependency (not extras-gated) since the instance registry became shared
across CTI-sync and this package; fastapi/uvicorn remain behind the
optional "cre" extra, needed only to actually serve cre_compare.app.
"""

from __future__ import annotations
