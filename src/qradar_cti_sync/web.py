from __future__ import annotations

import html
import json
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from qradar_cti_sync.config import load_config, save_config
from qradar_cti_sync.models import AggregatedIOC, AppConfig, QRadarConfig, SourceConfig
from qradar_cti_sync.publisher import FilePublisher
from qradar_cti_sync.sources import BUILTIN_SOURCES, SourceClient
from qradar_cti_sync.sync import aggregate_records, filter_by_source_matches


@dataclass(slots=True)
class PreviewResult:
    source_counts: dict[str, int]
    source_errors: dict[str, str]
    unique: dict[str, list[AggregatedIOC]]
    publishable: dict[str, list[AggregatedIOC]]


def default_config() -> AppConfig:
    sources = [
        SourceConfig(
            name=definition.name,
            enabled=True,
            weight=definition.default_weight,
            min_confidence=definition.default_weight,
            interval_seconds=definition.default_interval_seconds,
        )
        for definition in BUILTIN_SOURCES.values()
    ]
    return AppConfig(
        qradar=QRadarConfig(base_url="https://qradar.example.local", api_token="REPLACE_ME"),
        sources=sources,
        poll_interval_seconds=3600,
        output_dir="state",
        min_confidence=60,
        ip_min_source_matches=1,
        domain_min_source_matches=1,
        publish_mode="file",
        file_output_path="state/published_iocs.txt",
    )


def load_or_default_config(config_path: Path) -> AppConfig:
    if config_path.exists():
        return load_config(config_path)
    return default_config()


def collect_preview(config: AppConfig, source_client: SourceClient) -> PreviewResult:
    records = []
    source_counts: dict[str, int] = {}
    source_errors: dict[str, str] = {}

    for source_config in config.sources:
        if not source_config.enabled:
            continue
        try:
            fetched = source_client.fetch(source_config)
        except Exception as exc:
            source_errors[source_config.name] = str(exc)
            continue
        records.extend(fetched)
        source_counts[source_config.name] = len(fetched)

    aggregated = aggregate_records(records, config.min_confidence)
    publishable = filter_by_source_matches(
        aggregated,
        config.ip_min_source_matches,
        config.domain_min_source_matches,
    )
    return PreviewResult(
        source_counts=source_counts,
        source_errors=source_errors,
        unique={key: sorted(value.values(), key=lambda item: item.value) for key, value in aggregated.items()},
        publishable={key: sorted(value.values(), key=lambda item: item.value) for key, value in publishable.items()},
    )


def config_from_form(form: dict[str, list[str]], current: AppConfig) -> AppConfig:
    selected_sources = set(form.get("sources", []))
    sources = []
    for name, definition in BUILTIN_SOURCES.items():
        existing = next((item for item in current.sources if item.name == name), None)
        weight = _int_value(form, f"weight_{name}", existing.weight if existing else definition.default_weight)
        interval = _int_value(
            form,
            f"interval_{name}",
            existing.interval_seconds if existing else definition.default_interval_seconds,
        )
        sources.append(
            SourceConfig(
                name=name,
                enabled=name in selected_sources,
                weight=weight,
                min_confidence=weight,
                interval_seconds=interval,
            )
        )

    return AppConfig(
        qradar=QRadarConfig(
            base_url=_str_value(form, "qradar_base_url", current.qradar.base_url).rstrip("/"),
            api_token=_str_value(form, "qradar_api_token", current.qradar.api_token),
            api_version=_str_value(form, "qradar_api_version", current.qradar.api_version),
            verify_tls=_bool_value(form, "qradar_verify_tls"),
            ip_reference_set=_str_value(form, "ip_reference_set", current.qradar.ip_reference_set),
            domain_reference_set=_str_value(form, "domain_reference_set", current.qradar.domain_reference_set),
            time_to_live=_str_value(form, "time_to_live", current.qradar.time_to_live),
            timeout_type=current.qradar.timeout_type,
        ),
        sources=sources,
        poll_interval_seconds=_int_value(form, "poll_interval_seconds", current.poll_interval_seconds),
        output_dir=_str_value(form, "output_dir", current.output_dir),
        min_confidence=_int_value(form, "min_confidence", current.min_confidence),
        ip_min_source_matches=_int_value(form, "ip_min_source_matches", current.ip_min_source_matches),
        domain_min_source_matches=_int_value(
            form,
            "domain_min_source_matches",
            current.domain_min_source_matches,
        ),
        publish_mode=_str_value(form, "publish_mode", current.publish_mode),
        file_output_path=_str_value(form, "file_output_path", current.file_output_path),
    )


def _str_value(form: dict[str, list[str]], name: str, default: str) -> str:
    value = form.get(name, [default])[0].strip()
    return value or default


def _int_value(form: dict[str, list[str]], name: str, default: int) -> int:
    try:
        return max(1, int(form.get(name, [str(default)])[0]))
    except ValueError:
        return default


def _bool_value(form: dict[str, list[str]], name: str) -> bool:
    return form.get(name, ["off"])[0] == "on"


def run_web_server(config_path: Path, host: str, port: int) -> None:
    class Handler(WebHandler):
        app_config_path = config_path

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"QRadar CTI Sync web UI listening on http://{host}:{port}")
    server.serve_forever()


class WebHandler(BaseHTTPRequestHandler):
    app_config_path = Path("config/qradar_cti_sync.json")

    def do_GET(self) -> None:
        if self.path != "/":
            self.send_error(404)
            return
        config = load_or_default_config(self.app_config_path)
        self._send_html(render_page(config))

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        current = load_or_default_config(self.app_config_path)
        config = config_from_form(form, current)
        action = form.get("action", ["preview"])[0]

        message = ""
        preview: PreviewResult | None = None
        if action in {"save", "preview", "publish_file"}:
            save_config(config, self.app_config_path)
            message = f"Configuration saved to {self.app_config_path}"
        if action in {"preview", "publish_file"}:
            preview = collect_preview(config, SourceClient(verify_tls=config.qradar.verify_tls))
        if action == "publish_file" and preview:
            ip_values = [item.value for item in preview.publishable["ip"]]
            domain_values = [item.value for item in preview.publishable["domain"]]
            ip_count, domain_count = FilePublisher().publish(config, ip_values, domain_values)
            message = f"Published {ip_count} IP and {domain_count} domain indicators to {config.file_output_path}"

        self._send_html(render_page(config, preview=preview, message=message))

    def _send_html(self, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: Any) -> None:
        return


def render_page(config: AppConfig, preview: PreviewResult | None = None, message: str = "") -> str:
    source_rows = "\n".join(render_source_row(config, name) for name in BUILTIN_SOURCES)
    preview_html = render_preview(preview) if preview else render_empty_preview()
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>QRadar CTI Sync</title>
  <style>{CSS}</style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <div>
        <p class="eyebrow">CTI Feed Control</p>
        <h1>QRadar CTI Sync</h1>
      </div>
      <div class="status">{html.escape(message or "Preview feeds before writing to QRadar")}</div>
    </section>

    <form method="post" class="layout">
      <section class="panel controls">
        <h2>Collection</h2>
        <div class="grid two">
          {input_field("Minimum confidence", "min_confidence", config.min_confidence, "number")}
          {input_field("Poll interval seconds", "poll_interval_seconds", config.poll_interval_seconds, "number")}
          {input_field("IP source match threshold", "ip_min_source_matches", config.ip_min_source_matches, "number")}
          {input_field("Domain source match threshold", "domain_min_source_matches", config.domain_min_source_matches, "number")}
        </div>
        <div class="sources">
          {source_rows}
        </div>
      </section>

      <section class="panel">
        <h2>Publishing</h2>
        <div class="grid two">
          {text_field("IP reference set", "ip_reference_set", config.qradar.ip_reference_set)}
          {text_field("Domain reference set", "domain_reference_set", config.qradar.domain_reference_set)}
          {text_field("QRadar base URL", "qradar_base_url", config.qradar.base_url)}
          {text_field("QRadar API version", "qradar_api_version", config.qradar.api_version)}
          {password_field("QRadar SEC token", "qradar_api_token", config.qradar.api_token)}
          {text_field("Reference set TTL", "time_to_live", config.qradar.time_to_live)}
          {text_field("Output directory", "output_dir", config.output_dir)}
          {text_field("File output path", "file_output_path", config.file_output_path)}
        </div>
        <label class="check">
          <input type="checkbox" name="qradar_verify_tls" {"checked" if config.qradar.verify_tls else ""}>
          <span>Verify QRadar TLS certificates</span>
        </label>
        <label class="field">
          <span>Publish mode</span>
          <select name="publish_mode">
            <option value="file" {"selected" if config.publish_mode == "file" else ""}>file</option>
            <option value="qradar" {"selected" if config.publish_mode == "qradar" else ""}>qradar</option>
          </select>
        </label>
        <div class="actions">
          <button type="submit" name="action" value="preview">Preview feeds</button>
          <button type="submit" name="action" value="publish_file">Publish to file</button>
          <button type="submit" name="action" value="save" class="secondary">Save config</button>
        </div>
      </section>

      <section class="panel results">
        <h2>Preview</h2>
        {preview_html}
      </section>
    </form>
  </main>
</body>
</html>"""


def render_source_row(config: AppConfig, name: str) -> str:
    definition = BUILTIN_SOURCES[name]
    source_config = next((item for item in config.sources if item.name == name), None)
    enabled = source_config.enabled if source_config else True
    weight = source_config.weight if source_config else definition.default_weight
    interval = source_config.interval_seconds if source_config else definition.default_interval_seconds
    return f"""
    <div class="source-row">
      <label class="check source-name">
        <input type="checkbox" name="sources" value="{html.escape(name)}" {"checked" if enabled else ""}>
        <span>{html.escape(name)}</span>
      </label>
      <span class="badge">{html.escape(definition.indicator_hint)}</span>
      <label>Weight <input type="number" name="weight_{html.escape(name)}" value="{weight}" min="1" max="100"></label>
      <label>Interval <input type="number" name="interval_{html.escape(name)}" value="{interval}" min="1"></label>
    </div>"""


def render_preview(preview: PreviewResult) -> str:
    return f"""
    <div class="metrics">
      <div><strong>{len(preview.unique["ip"])}</strong><span>unique IP</span></div>
      <div><strong>{len(preview.publishable["ip"])}</strong><span>publishable IP</span></div>
      <div><strong>{len(preview.unique["domain"])}</strong><span>unique domain</span></div>
      <div><strong>{len(preview.publishable["domain"])}</strong><span>publishable domain</span></div>
    </div>
    {render_source_counts(preview)}
    <div class="tables">
      {render_ioc_table("Publishable IPs", preview.publishable["ip"])}
      {render_ioc_table("Publishable Domains", preview.publishable["domain"])}
    </div>
    {render_errors(preview.source_errors)}
    """


def render_empty_preview() -> str:
    return "<p class=\"muted\">Run a preview to collect enabled feeds and see publishable indicators.</p>"


def render_source_counts(preview: PreviewResult) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(name)}</td><td>{count}</td></tr>"
        for name, count in sorted(preview.source_counts.items())
    )
    return f"<table><thead><tr><th>Source</th><th>Records</th></tr></thead><tbody>{rows}</tbody></table>"


def render_ioc_table(title: str, items: list[AggregatedIOC]) -> str:
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(item.value)}</td>"
        f"<td>{item.confidence}</td>"
        f"<td>{len(item.sources)}</td>"
        f"<td>{html.escape(', '.join(sorted(item.sources)))}</td>"
        "</tr>"
        for item in items[:200]
    )
    if not rows:
        rows = "<tr><td colspan=\"4\" class=\"muted\">No matching indicators</td></tr>"
    return (
        f"<div><h3>{html.escape(title)}</h3>"
        "<table><thead><tr><th>Indicator</th><th>Confidence</th><th>Sources</th><th>Source names</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
    )


def render_errors(errors: dict[str, str]) -> str:
    if not errors:
        return ""
    rows = "".join(
        f"<tr><td>{html.escape(name)}</td><td>{html.escape(error)}</td></tr>"
        for name, error in sorted(errors.items())
    )
    return f"<h3>Source errors</h3><table><tbody>{rows}</tbody></table>"


def input_field(label: str, name: str, value: int, field_type: str) -> str:
    return (
        f"<label class=\"field\"><span>{html.escape(label)}</span>"
        f"<input type=\"{field_type}\" name=\"{html.escape(name)}\" value=\"{value}\" min=\"1\"></label>"
    )


def text_field(label: str, name: str, value: str) -> str:
    return (
        f"<label class=\"field\"><span>{html.escape(label)}</span>"
        f"<input type=\"text\" name=\"{html.escape(name)}\" value=\"{html.escape(value)}\"></label>"
    )


def password_field(label: str, name: str, value: str) -> str:
    return (
        f"<label class=\"field\"><span>{html.escape(label)}</span>"
        f"<input type=\"password\" name=\"{html.escape(name)}\" value=\"{html.escape(value)}\"></label>"
    )


CSS = """
:root {
  --ink: #17211b;
  --muted: #657267;
  --paper: #f7f4ec;
  --panel: #fffdf7;
  --line: #d7d0c2;
  --accent: #146c5f;
  --accent-strong: #0d4e45;
  --warn: #a53f2b;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  color: var(--ink);
  background:
    linear-gradient(120deg, rgba(20, 108, 95, .10), transparent 38%),
    repeating-linear-gradient(90deg, rgba(23, 33, 27, .035) 0 1px, transparent 1px 42px),
    var(--paper);
  font-family: "Segoe UI", Tahoma, sans-serif;
}
.shell { width: min(1460px, calc(100% - 32px)); margin: 24px auto 48px; }
.hero {
  min-height: 132px;
  display: flex;
  align-items: end;
  justify-content: space-between;
  gap: 24px;
  border-bottom: 2px solid var(--ink);
  padding-bottom: 18px;
}
.eyebrow { color: var(--accent); font-weight: 700; letter-spacing: 0; margin: 0 0 8px; }
h1, h2, h3 { margin: 0; letter-spacing: 0; }
h1 { font-size: clamp(38px, 6vw, 78px); line-height: .92; }
h2 { font-size: 22px; margin-bottom: 18px; }
h3 { font-size: 16px; margin: 20px 0 10px; }
.status {
  max-width: 520px;
  border: 1px solid var(--line);
  background: rgba(255, 253, 247, .76);
  padding: 12px 14px;
  font-weight: 650;
}
.layout { display: grid; grid-template-columns: 1.05fr .95fr; gap: 18px; margin-top: 22px; }
.panel {
  background: rgba(255, 253, 247, .88);
  border: 1px solid var(--line);
  padding: 18px;
  box-shadow: 0 18px 36px rgba(23, 33, 27, .08);
}
.results { grid-column: 1 / -1; }
.grid { display: grid; gap: 12px; }
.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.field { display: grid; gap: 6px; font-size: 13px; color: var(--muted); font-weight: 650; }
input, select {
  width: 100%;
  border: 1px solid var(--line);
  background: #fff;
  color: var(--ink);
  min-height: 38px;
  padding: 8px 10px;
  font: inherit;
}
.check { display: inline-flex; align-items: center; gap: 8px; color: var(--ink); font-weight: 650; }
.check input { width: 16px; min-height: 16px; }
.sources { display: grid; gap: 10px; margin-top: 18px; }
.source-row {
  display: grid;
  grid-template-columns: minmax(260px, 1fr) 80px 120px 140px;
  align-items: center;
  gap: 12px;
  border: 1px solid var(--line);
  padding: 10px;
  background: #fff;
}
.source-row label:not(.check) { color: var(--muted); font-size: 12px; font-weight: 700; }
.source-name span { word-break: break-word; }
.badge {
  justify-self: start;
  border: 1px solid var(--accent);
  color: var(--accent-strong);
  padding: 4px 8px;
  font-size: 12px;
  font-weight: 800;
}
.actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
button {
  border: 0;
  background: var(--accent);
  color: white;
  padding: 11px 16px;
  font-weight: 800;
  cursor: pointer;
}
button.secondary { background: var(--ink); }
.metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
.metrics div { border: 1px solid var(--line); background: #fff; padding: 14px; }
.metrics strong { display: block; font-size: 30px; line-height: 1; }
.metrics span { color: var(--muted); font-size: 13px; font-weight: 700; }
.tables { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }
table { width: 100%; border-collapse: collapse; background: #fff; }
th, td { border: 1px solid var(--line); padding: 8px 10px; text-align: left; vertical-align: top; font-size: 13px; }
th { color: var(--muted); background: #f0ece2; }
.muted { color: var(--muted); }
@media (max-width: 980px) {
  .layout, .tables, .two { grid-template-columns: 1fr; }
  .hero { align-items: start; flex-direction: column; }
  .source-row { grid-template-columns: 1fr 72px; }
}
"""
