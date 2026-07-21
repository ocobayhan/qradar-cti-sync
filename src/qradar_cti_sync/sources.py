from __future__ import annotations

import csv
import io
import json
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from qradar_cti_sync.models import CustomSourceConfig, IOCRecord, SourceConfig
from qradar_cti_sync.normalizers import normalize_indicator


Parser = Callable[[str, "SourceDefinition"], list[IOCRecord]]


@dataclass(frozen=True, slots=True)
class SourceDefinition:
    name: str
    url: str
    parser: Parser
    indicator_hint: str
    description: str = ""
    default_weight: int = 60
    default_interval_seconds: int = 3600
    paginate: bool = False
    page_url_template: str | None = None
    has_more_pages: Callable[[str], bool] | None = None
    max_pages: int = 100


def _build_records(source: str, value: str, hint: str, confidence: int) -> list[IOCRecord]:
    normalized_list = normalize_indicator(value, preferred_type=hint)
    records = []
    for normalized_value, indicator_type in normalized_list:
        records.append(
            IOCRecord(
                value=normalized_value,
                indicator_type=indicator_type,
                source=source,
                confidence=confidence,
                raw_value=value,
            )
        )
    return records


def parse_plain_lines(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        recs = _build_records(definition.name, line, definition.indicator_hint, definition.default_weight)
        records.extend(recs)
    return records


def parse_csv_column(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    reader = csv.reader(io.StringIO(content))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        for value in row:
            value = value.strip()
            if "://" in value or "." in value:
                recs = _build_records(
                    definition.name, value, definition.indicator_hint, definition.default_weight
                )
                if recs:
                    records.extend(recs)
                    break
    return records


def parse_ipsum(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            ip_val = parts[0]
            try:
                level = int(parts[1])
            except ValueError:
                level = 1
            
            if level >= 7:
                conf = 90
            elif level >= 3:
                conf = 70
            else:
                conf = 50
                
            recs = _build_records(definition.name, ip_val, definition.indicator_hint, conf)
            records.extend(recs)
    return records


def parse_spamhaus_drop(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        
        ip_val = line.split(";")[0].strip()
        recs = _build_records(definition.name, ip_val, definition.indicator_hint, definition.default_weight)
        records.extend(recs)
    return records


def parse_dshield_block_list(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        start_ip = parts[0].strip()
        prefix_len = parts[2].strip()
        if not start_ip or not prefix_len.isdigit():
            continue
        records.extend(
            _build_records(definition.name, f"{start_ip}/{prefix_len}", definition.indicator_hint, definition.default_weight)
        )
    return records


def parse_alienvault_reputation(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        ip_val = line.split("#")[0].strip()
        if not ip_val:
            continue
        records.extend(_build_records(definition.name, ip_val, definition.indicator_hint, definition.default_weight))
    return records


def parse_threatfox_csv(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    data_lines = [line for line in content.splitlines() if line and not line.startswith("#")]
    for row in csv.reader(data_lines, skipinitialspace=True):
        if len(row) < 10:
            continue
        ioc_value = row[2].strip().strip('"')
        ioc_type = row[3].strip().strip('"')
        try:
            confidence = int(row[9].strip().strip('"'))
        except ValueError:
            confidence = definition.default_weight
        if ioc_type in ("domain", "url"):
            hint = "domain"
            value = ioc_value
        elif ioc_type == "ip:port":
            hint = "ip"
            value = ioc_value.split(":")[0]
        else:
            continue
        records.extend(_build_records(definition.name, value, hint, confidence))
    return records


def parse_turris_greylist(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    data_lines = [line for line in content.splitlines() if line and not line.startswith("#")]
    for row in csv.reader(data_lines):
        if not row or row[0].strip().lower() == "address":
            continue
        ip_val = row[0].strip()
        if not ip_val:
            continue
        records.extend(_build_records(definition.name, ip_val, definition.indicator_hint, definition.default_weight))
    return records


def parse_phishstats_json(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    try:
        data = json.loads(content)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f"PhishStats response was not valid JSON — the API may have changed: {exc}") from exc
    if not isinstance(data, list):
        return records
    for item in data:
        if not isinstance(item, dict):
            continue
        host = item.get("host")
        if not host:
            continue
        records.extend(_build_records(definition.name, host, "domain", definition.default_weight))
    return records


def parse_usom_api(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    one_month_ago = datetime.now() - timedelta(days=30)

    try:
        data = json.loads(content)
    except (ValueError, TypeError) as exc:
        # A non-JSON response usually means the USOM site/API changed shape
        # (seen in practice: an HTML page instead of the JSON API). Raising
        # here — instead of silently returning no records — is what lets
        # this show up as an Error in the Sources health table rather than
        # looking identical to "0 new indicators today".
        raise RuntimeError(f"USOM response was not valid JSON — the site/API may have changed: {exc}") from exc

    for item in data.get("models", []):
        dt_str = item.get("date", "")
        if dt_str:
            try:
                dt = datetime.fromisoformat(dt_str.split(".")[0])
                if dt < one_month_ago:
                    continue
            except ValueError:
                pass

        val = item.get("url") or item.get("domain")
        if not val:
            continue

        crit = item.get("criticality_level", 1)
        conf = definition.default_weight
        if crit >= 3:
            conf = 90
        elif crit == 2:
            conf = 70

        hint = "domain" if item.get("type") == "domain" else "ip"
        records.extend(_build_records(definition.name, val, hint, conf))

    return records


def usom_page_has_recent_models(content: str) -> bool:
    one_month_ago = datetime.now() - timedelta(days=30)
    try:
        data = json.loads(content)
    except Exception:
        return False
    models = data.get("models", [])
    if not models:
        return False
    for item in models:
        dt_str = item.get("date", "")
        if not dt_str:
            continue
        try:
            if datetime.fromisoformat(dt_str.split(".")[0]) < one_month_ago:
                return False
        except ValueError:
            continue
    return True


BUILTIN_SOURCES: dict[str, SourceDefinition] = {
    "usom_tr_api": SourceDefinition(
        name="usom_tr_api",
        url="https://www.usom.gov.tr/api/address/index?page=1",
        parser=parse_usom_api,
        indicator_hint="domain",
        description="Türkiye USOM (Ulusal Siber Olaylara Müdahale Merkezi) — resmî olarak bildirilen zararlı/şüpheli domain listesi.",
        default_weight=70,
        default_interval_seconds=3600,
        paginate=True,
        page_url_template="https://www.usom.gov.tr/api/address/index?page={page}",
        has_more_pages=usom_page_has_recent_models,
    ),
    "cins_army_badguys": SourceDefinition(
        name="cins_army_badguys",
        url="https://cinsscore.com/list/ci-badguys.txt",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="CINS Army — sık saldırgan davranış sergilediği tespit edilen IP adreslerinin listesi.",
        default_weight=75,
        default_interval_seconds=3600,
    ),
    "abuse_ch_feodo_ip_blocklist": SourceDefinition(
        name="abuse_ch_feodo_ip_blocklist",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        parser=parse_csv_column,
        indicator_hint="ip",
        description="Feodo Tracker (abuse.ch) — Emotet/Dridex/QakBot gibi botnet ailelerinin komuta-kontrol (C2) sunucu IP'leri.",
        default_weight=75,
    ),
    "abuse_ch_urlhaus_online": SourceDefinition(
        name="abuse_ch_urlhaus_online",
        url="https://urlhaus.abuse.ch/downloads/csv_online/",
        parser=parse_csv_column,
        indicator_hint="domain",
        description="URLhaus (abuse.ch) — hâlâ aktif olduğu doğrulanmış, zararlı yazılım dağıtan URL/domain listesi.",
        default_weight=65,
    ),
    "openphish_feed": SourceDefinition(
        name="openphish_feed",
        url="https://openphish.com/feed.txt",
        parser=parse_plain_lines,
        indicator_hint="domain",
        description="OpenPhish — güncel, doğrulanmış oltalama (phishing) URL/domain listesi.",
        default_weight=65,
        default_interval_seconds=1800,
    ),
    "stamparm_ipsum": SourceDefinition(
        name="stamparm_ipsum",
        url="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        parser=parse_ipsum,
        indicator_hint="ip",
        description="IPsum — düzinelerce açık kaynak tehdit listesinden derlenen, birden fazla listede geçen IP'leri birleştiren bir havuz.",
        default_weight=70,
        default_interval_seconds=86400,
    ),
    "firehol_level1": SourceDefinition(
        name="firehol_level1",
        url="https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="FireHOL Level 1 — yanlış pozitif riski en düşük, geniş kapsamlı saldırgan IP/ağ listesi.",
        default_weight=80,
    ),
    "blocklist_de_all": SourceDefinition(
        name="blocklist_de_all",
        url="https://lists.blocklist.de/lists/all.txt",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="Blocklist.de — fail2ban benzeri sensörlerin topladığı, SSH/mail/web gibi servislere saldıran IP'lerin listesi.",
        default_weight=65,
        default_interval_seconds=3600,
    ),
    "spamhaus_drop": SourceDefinition(
        name="spamhaus_drop",
        url="https://www.spamhaus.org/drop/drop.txt",
        parser=parse_spamhaus_drop,
        indicator_hint="ip",
        description="Spamhaus DROP — tamamen ele geçirilmiş veya doğrudan siber suç amacıyla kiralanan IP ağ blokları.",
        default_weight=90,
        default_interval_seconds=86400,
    ),
    "emerging_threats_compromised": SourceDefinition(
        name="emerging_threats_compromised",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="Proofpoint Emerging Threats — ele geçirildiği doğrulanmış, aktif saldırgan IP listesi.",
        default_weight=80,
        default_interval_seconds=86400,
    ),
    "binary_defense_banlist": SourceDefinition(
        name="binary_defense_banlist",
        url="https://www.binarydefense.com/banlist.txt",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="Binary Defense — kendi honeypot ağından topladığı, gerçek zamanlı saldırgan IP listesi.",
        default_weight=85,
        default_interval_seconds=86400,
    ),
    "isc_tor_exit_nodes": SourceDefinition(
        name="isc_tor_exit_nodes",
        url="http://isc-threat-feeds.projectlaunchpad.net/threatlist/torexit",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="SANS ISC — Tor ağının çıkış (exit) node IP'lerinin listesi.",
        default_weight=65,
        default_interval_seconds=3600,
    ),
    "isc_bots": SourceDefinition(
        name="isc_bots",
        url="http://isc-threat-feeds.projectlaunchpad.net/threatcategory/bots",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="SANS ISC — bot/otomatik saldırgan davranış gözlemlenen IP listesi.",
        default_weight=75,
        default_interval_seconds=3600,
    ),
    "dshield_block_list": SourceDefinition(
        name="dshield_block_list",
        url="https://www.dshield.org/block.txt",
        parser=parse_dshield_block_list,
        indicator_hint="ip",
        description="SANS DShield — dünya genelinde en çok saldırı bildirilen ağ bloklarının listesi.",
        default_weight=85,
        default_interval_seconds=86400,
    ),
    "firehol_level2": SourceDefinition(
        name="firehol_level2",
        url="https://iplists.firehol.org/files/firehol_level2.netset",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="FireHOL Level 2 — Level 1'e göre daha geniş kapsamlı, orta güvenilirlikte ek saldırgan IP listesi.",
        default_weight=70,
        default_interval_seconds=86400,
    ),
    "alienvault_reputation": SourceDefinition(
        name="alienvault_reputation",
        url="https://reputation.alienvault.com/reputation.data",
        parser=parse_alienvault_reputation,
        indicator_hint="ip",
        description="AlienVault OTX — kötü amaçlı faaliyetle ilişkilendirilmiş IP'lerin itibar (reputation) veritabanı.",
        default_weight=65,
        default_interval_seconds=3600,
    ),
    "abuse_ch_threatfox": SourceDefinition(
        name="abuse_ch_threatfox",
        url="https://threatfox.abuse.ch/export/csv/recent/",
        parser=parse_threatfox_csv,
        indicator_hint="domain",
        description="ThreatFox (abuse.ch) — topluluk tarafından paylaşılan güncel IOC'ler (IP ve domain karışık).",
        default_weight=75,
        default_interval_seconds=1800,
    ),
    "tor_project_exit_nodes": SourceDefinition(
        name="tor_project_exit_nodes",
        url="https://check.torproject.org/torbulkexitlist",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="Tor Project — projenin kendi resmî, güncel Tor çıkış node IP listesi.",
        default_weight=60,
        default_interval_seconds=3600,
    ),
    "greensnow_blocklist": SourceDefinition(
        name="greensnow_blocklist",
        url="https://blocklist.greensnow.co/greensnow.txt",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="GreenSnow — gerçek zamanlı olarak tarama/saldırı yaptığı tespit edilen IP listesi.",
        default_weight=70,
        default_interval_seconds=3600,
    ),
    "turris_sentinel_greylist": SourceDefinition(
        name="turris_sentinel_greylist",
        url="https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv",
        parser=parse_turris_greylist,
        indicator_hint="ip",
        description="Turris Sentinel — şüpheli ağ davranışı gözlemlenen (kesin değil, gri liste) IP'ler.",
        default_weight=60,
        default_interval_seconds=86400,
    ),
    "firehol_webserver": SourceDefinition(
        name="firehol_webserver",
        url="https://iplists.firehol.org/files/firehol_webserver.netset",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="FireHOL — özellikle web sunucularına saldıran IP'lere odaklanan liste.",
        default_weight=65,
        default_interval_seconds=86400,
    ),
    "firehol_abusers_1d": SourceDefinition(
        name="firehol_abusers_1d",
        url="https://iplists.firehol.org/files/firehol_abusers_1d.netset",
        parser=parse_plain_lines,
        indicator_hint="ip",
        description="FireHOL — son 24 saat içinde kötüye kullanım bildirilen, güncelliği yüksek IP listesi.",
        default_weight=70,
        default_interval_seconds=86400,
    ),
    "phishstats": SourceDefinition(
        name="phishstats",
        url="https://api.phishstats.info/api/phishing?_sort=-id",
        parser=parse_phishstats_json,
        indicator_hint="domain",
        description="PhishStats — güncel, puanlanmış oltalama (phishing) domain/host listesi.",
        default_weight=65,
        default_interval_seconds=1800,
    ),
    "phishing_database": SourceDefinition(
        name="phishing_database",
        url="https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        parser=parse_plain_lines,
        indicator_hint="domain",
        description="Phishing.Database — çok geniş kapsamlı, aktif oltalama domain listesi (yüz binlerce kayıt, dikkatli kullan).",
        default_weight=60,
        default_interval_seconds=86400,
    ),
    "malware_filter_phishing": SourceDefinition(
        name="malware_filter_phishing",
        url="https://curbengh.github.io/malware-filter/phishing-filter-domains.txt",
        parser=parse_plain_lines,
        indicator_hint="domain",
        description="malware-filter projesi — zararlı yazılım ve oltalama amaçlı kullanılan domain'lerin filtre listesi.",
        default_weight=65,
        default_interval_seconds=43200,
    ),
}


def _resolve_json_path(data: Any, path: str) -> Any:
    current = data
    for key in path.split("."):
        if not key:
            continue
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def parse_custom_plain(content: str, custom: CustomSourceConfig) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        records.extend(_build_records(custom.name, line, custom.indicator_hint, custom.weight))
    return records


def parse_custom_csv(content: str, custom: CustomSourceConfig) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for row in csv.reader(io.StringIO(content)):
        if not row or row[0].startswith("#"):
            continue
        for value in row:
            value = value.strip()
            if "://" in value or "." in value:
                recs = _build_records(custom.name, value, custom.indicator_hint, custom.weight)
                if recs:
                    records.extend(recs)
                    break
    return records


def parse_custom_json(content: str, custom: CustomSourceConfig) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    try:
        data = json.loads(content)
    except (ValueError, TypeError):
        return records
    items = _resolve_json_path(data, custom.json_list_path) if custom.json_list_path else data
    if not isinstance(items, list):
        return records
    for item in items:
        value = _resolve_json_path(item, custom.json_value_path) if custom.json_value_path else item
        if not isinstance(value, str) or not value:
            continue
        records.extend(_build_records(custom.name, value, custom.indicator_hint, custom.weight))
    return records


CUSTOM_FORMAT_PARSERS: dict[str, Callable[[str, CustomSourceConfig], list[IOCRecord]]] = {
    "plain": parse_custom_plain,
    "csv": parse_custom_csv,
    "json": parse_custom_json,
}


class SourceClient:
    def __init__(self, timeout: int = 30, verify_tls: bool = True) -> None:
        self.timeout = timeout
        self.verify_tls = verify_tls

    def fetch(self, config: SourceConfig) -> list[IOCRecord]:
        definition = BUILTIN_SOURCES.get(config.name)
        if definition is None:
            raise RuntimeError(
                f"'{config.name}' is no longer a built-in source (removed or renamed in a catalog "
                "update) — disable it or migrate it to a custom feed under Sources."
            )
        if definition.paginate:
            records = self._fetch_paginated(definition)
        else:
            content = self._fetch_text(definition.url, config.name)
            records = definition.parser(content, definition)
        for record in records:
            record.confidence = max(record.confidence, config.weight)
        return records

    def fetch_custom(self, custom: CustomSourceConfig) -> list[IOCRecord]:
        parser = CUSTOM_FORMAT_PARSERS.get(custom.format)
        if parser is None:
            raise ValueError(f"Unsupported custom feed format: {custom.format}")
        content = self._fetch_text(custom.url, custom.name)
        records = parser(content, custom)
        for record in records:
            record.confidence = max(record.confidence, custom.weight)
        return records

    def _fetch_text(self, url: str, source_name: str) -> str:
        request = Request(url, headers={"User-Agent": "qradar-cti-sync/0.1.0"})
        context = ssl.create_default_context()
        if not self.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with urlopen(request, timeout=self.timeout, context=context) as response:
                return response.read().decode("utf-8", errors="replace")
        except (HTTPError, URLError) as exc:
            raise RuntimeError(f"Source fetch failed for {source_name}: {exc}") from exc

    def _fetch_paginated(self, definition: SourceDefinition) -> list[IOCRecord]:
        records: list[IOCRecord] = []
        template = definition.page_url_template or definition.url
        for page in range(1, definition.max_pages + 1):
            url = template.format(page=page)
            try:
                content = self._fetch_text(url, definition.name)
                page_records = definition.parser(content, definition)
            except RuntimeError:
                # A transient hiccup after page 1 shouldn't discard everything
                # already collected; a failure on page 1 means the source is
                # down/broken and should surface as an error, not empty.
                if page == 1:
                    raise
                break
            records.extend(page_records)
            if definition.has_more_pages and not definition.has_more_pages(content):
                break
            if page < definition.max_pages:
                time.sleep(0.2)
        return records
