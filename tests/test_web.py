from __future__ import annotations

import http.client
import io
import json
import os
import sys
import threading
import unittest
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
import shutil
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.auth import auth_required, verify_credentials
from qradar_cti_sync.config import save_config
from qradar_cti_sync.credentials import get_stored_credential, set_stored_credential
from qradar_cti_sync.cre_compare.collector import InstanceCollectionResult, SectionResult
from qradar_cti_sync.cre_compare.models import RuleSnapshot
from qradar_cti_sync.instance_registry import Instance
from qradar_cti_sync.models import (
    AppConfig,
    IOCRecord,
    PublishRule,
    QRadarConfig,
    SourceConfig,
)
from qradar_cti_sync.sources import BUILTIN_SOURCES, parse_usom_api
from qradar_cti_sync.web import (
    add_custom_source,
    add_global_excluded_value,
    add_instance_reference_values,
    add_rule_from_filter,
    apply_rule_action,
    add_file_reference_values,
    append_audit_entry,
    backup_config_once,
    collect_now_cre,
    collect_preview,
    config_from_form,
    create_instance_reference_set,
    default_config,
    delete_custom_source,
    delete_instance_reference_set,
    delete_instance_reference_value,
    enabled_source_count,
    filter_audit_entries,
    filter_managed_rules,
    filter_reference_rows,
    filter_snapshot_items,
    handle_post_action,
    LARGE_PUBLISH_BATCH_THRESHOLD,
    _backups_enabled,
    _CRE_COLLECT_LOCK,
    _fetch_instance_reference_sets,
    _list_instances,
    _prune_old_backups,
    _summarize_cre_collect_results,
    load_audit_entries,
    load_reference_set_content,
    mark_reference_sets_created,
    load_scan_snapshot,
    load_scan_snapshot_as_preview,
    normalize_manual_reference_values,
    render_admin_giris_paneli,
    render_audit_tab,
    render_cti_deger_satiri,
    render_gelismis_tab,
    render_hedef_satiri,
    render_instance_referans_seti_satiri,
    render_kural_karsilastirma_liste,
    render_kural_karsilastirma_tab,
    render_mitre_slot,
    render_referans_seti_detay_govde,
    render_referans_setleri_tab,
    render_tum_referans_setleri_liste,
    render_tum_referans_setleri_tab,
    remove_file_reference_value,
    remove_global_excluded_value,
    render_cti_verisi_tab,
    render_kaynak_secici,
    render_panel_tab,
    render_yayinla_tab,
    save_instances_from_form,
    save_scan_snapshot,
    set_admin_credential_from_form,
    target_is_configured,
    target_readiness_issue,
    write_scan_snapshot,
    update_custom_source,
    with_builtin_source_catalog,
    PreviewResult,
    ReferenceSetRow,
    ThreadingHTTPServer,
    WebHandler,
)
from qradar_cti_sync.db import default_session_factory
from qradar_cti_sync.instance_registry import (
    add_or_update_instance,
    clear_instance_token,
    get_instance_by_name,
    resolve_token,
    set_instance_token,
)
from qradar_cti_sync.models import AggregatedIOC, CustomSourceConfig


class FakeSourceClient:
    def fetch(self, source_config: SourceConfig) -> list[IOCRecord]:
        records = {
            "source-a": [
                IOCRecord("8.8.8.8", "ip", "source-a", 80, "8.8.8.8"),
                IOCRecord("example.com", "domain", "source-a", 80, "example.com"),
            ],
            "source-b": [
                IOCRecord("8.8.8.8", "ip", "source-b", 80, "8.8.8.8"),
                IOCRecord("other.example", "domain", "source-b", 80, "other.example"),
            ],
        }
        return records[source_config.name]


class WebPreviewTests(unittest.TestCase):
    def test_collect_preview_separates_unique_and_publishable_iocs(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
            min_confidence=60,
            publish_rules=[
                PublishRule(
                    name="ip-two-sources",
                    indicator_type="ip",
                    reference_set="IP_TWO_SOURCES",
                    min_confidence=60,
                    min_source_matches=2,
                ),
                PublishRule(
                    name="domain-two-sources",
                    indicator_type="domain",
                    reference_set="DOMAIN_TWO_SOURCES",
                    min_confidence=60,
                    min_source_matches=2,
                ),
            ],
        )
        preview = collect_preview(config, FakeSourceClient())

        self.assertEqual(len(preview.unique["ip"]), 1)
        self.assertEqual(len(preview.rule_matches["ip-two-sources"]), 1)
        self.assertEqual(len(preview.unique["domain"]), 2)
        self.assertEqual(len(preview.rule_matches["domain-two-sources"]), 0)

        rendered = render_yayinla_tab(config, {}, preview)
        self.assertIn("Benzersiz IP", rendered)
        self.assertIn("Benzersiz Domain", rendered)
        self.assertIn("Yayın kapsamı", rendered)

    def test_cins_army_badguys_source_is_available(self) -> None:
        source = BUILTIN_SOURCES["cins_army_badguys"]

        self.assertEqual(source.indicator_hint, "ip")
        self.assertEqual(source.url, "https://cinsscore.com/list/ci-badguys.txt")

    def test_usom_parser_parses_only_supplied_page_content(self) -> None:
        definition = BUILTIN_SOURCES["usom_tr_api"]
        today = datetime.now().replace(microsecond=0).isoformat()
        content = (
            '{"models": ['
            f'{{"date": "{today}", "url": "bad.example", "type": "domain", "criticality_level": 3}}'
            "]}"
        )

        records = parse_usom_api(content, definition)

        self.assertEqual([record.value for record in records], ["bad.example"])
        self.assertEqual(records[0].indicator_type, "domain")
        self.assertEqual(records[0].confidence, 90)

    def test_file_reference_set_content_can_be_loaded_and_deleted(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            output_path = temp_dir / "reference_sets.txt"
            output_path.write_text(
                "[High IP -> primary/CTI_IP_HIGH]\n"
                "8.8.8.8\n"
                "1.1.1.1\n"
                "\n"
                "[Medium Domain -> primary/CTI_DOMAIN_MEDIUM]\n"
                "example.com\n",
                encoding="utf-8",
            )
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[],
                publish_mode="file",
                file_output_path=str(output_path),
                publish_rules=[
                    PublishRule(
                        name="High IP",
                        indicator_type="ip",
                        reference_set="CTI_IP_HIGH",
                    )
                ],
            )

            content = load_reference_set_content(config, config.publish_rules[0])
            self.assertIsNotNone(content)
            assert content is not None
            self.assertEqual([row.value for row in content.rows], ["8.8.8.8", "1.1.1.1"])

            self.assertTrue(remove_file_reference_value(str(output_path), "CTI_IP_HIGH", "8.8.8.8"))
            content = load_reference_set_content(config, config.publish_rules[0])
            self.assertIsNotNone(content)
            assert content is not None
            self.assertEqual([row.value for row in content.rows], ["1.1.1.1"])
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_manual_reference_values_are_normalized_and_added_to_file_set(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_manual_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            output_path = temp_dir / "reference_sets.txt"
            output_path.write_text(
                "[High IP -> primary/CTI_IP_HIGH]\n"
                "8.8.8.8\n",
                encoding="utf-8",
            )
            rule = PublishRule(
                name="High IP",
                indicator_type="ip",
                reference_set="CTI_IP_HIGH",
            )
            values, rejected = normalize_manual_reference_values(
                "8.8.8.8\n1.1.1.1\nnot-an-ip",
                "ip",
            )

            self.assertEqual(values, ["8.8.8.8", "1.1.1.1"])
            self.assertEqual(rejected, ["not-an-ip"])
            self.assertEqual(add_file_reference_values(str(output_path), rule, values), 1)
            content = output_path.read_text(encoding="utf-8")
            self.assertIn("8.8.8.8", content)
            self.assertIn("1.1.1.1", content)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_apply_rule_action_adds_and_deletes_reference_set_rules(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[],
            publish_rules=[
                PublishRule(name="existing", indicator_type="ip", reference_set="CTI_EXISTING")
            ],
        )

        added = apply_rule_action(
            {
                "action": ["add_rule"],
                "new_reference_set": ["CTI_IP_HIGH"],
                "new_rule_name": ["High IP"],
                "new_indicator_type": ["ip"],
                "new_min_confidence": ["85"],
                "new_min_source_matches": ["2"],
            },
            config,
        )
        self.assertEqual(len(added.publish_rules), 2)
        self.assertEqual(added.publish_rules[1].reference_set, "CTI_IP_HIGH")
        self.assertEqual(added.publish_rules[1].min_confidence, 85)

        deleted = apply_rule_action(
            {"action": ["delete_rule"], "rule_index": ["0"]},
            added,
        )
        self.assertEqual([rule.reference_set for rule in deleted.publish_rules], ["CTI_IP_HIGH"])

    def test_locked_rule_lifecycle_fields_are_preserved_on_save(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[],
            publish_rules=[
                PublishRule(
                    name="created",
                    indicator_type="ip",
                    reference_set="CTI_LOCKED_IP",
                    time_to_live="7 days",
                    timeout_type="LAST_SEEN",
                    reference_set_created=True,
                )
            ],
        )

        updated = apply_rule_action(
            {
                "action": ["save_rule"],
                "rule_index": ["0"],
                "rule_name": ["renamed"],
                "rule_reference_set": ["CTI_SHOULD_NOT_CHANGE"],
                "rule_indicator_type": ["domain"],
                "rule_time_to_live": ["30 days"],
                "rule_timeout_type": ["FIRST_SEEN"],
                "rule_min_confidence": ["90"],
                "rule_min_source_matches": ["2"],
            },
            config,
        )

        rule = updated.publish_rules[0]
        self.assertEqual(rule.name, "renamed")
        self.assertEqual(rule.reference_set, "CTI_LOCKED_IP")
        self.assertEqual(rule.indicator_type, "ip")
        self.assertEqual(rule.time_to_live, "7 days")
        self.assertEqual(rule.timeout_type, "LAST_SEEN")
        self.assertEqual(rule.min_confidence, 90)

    def test_excluded_values_are_preserved_across_a_rule_save(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[],
            publish_rules=[
                PublishRule(
                    name="created",
                    indicator_type="ip",
                    reference_set="CTI_LOCKED_IP",
                    reference_set_created=True,
                    excluded_values=["1.2.3.4"],
                )
            ],
        )

        updated = apply_rule_action(
            {"action": ["save_rule"], "rule_index": ["0"], "rule_min_confidence": ["70"]},
            config,
        )

        self.assertEqual(updated.publish_rules[0].excluded_values, ["1.2.3.4"])

    def test_scheduler_is_disabled_by_default_and_requires_operator_toggle(self) -> None:
        config = default_config()

        self.assertFalse(config.scheduler_enabled)
        updated = config_from_form(
            {"scheduler_enabled_present": ["1"], "scheduler_enabled": ["on"]},
            config,
        )
        self.assertTrue(updated.scheduler_enabled)

    def test_config_from_form_preserves_global_excluded_values_on_unrelated_saves(self) -> None:
        # config_from_form runs on every POST, regardless of which action
        # the form was actually for. There's no form field for
        # global_excluded_values (it's only ever changed via the dedicated
        # add/remove actions), so it must always be carried forward from
        # `current` — otherwise an unrelated save (e.g. Beslemeler's
        # "Kaydet") would silently wipe the blacklist back to empty.
        config = replace(default_config(), global_excluded_values=["203.0.113.5", "evil.example.com"])
        updated = config_from_form({"scheduler_enabled_present": ["1"]}, config)
        self.assertEqual(updated.global_excluded_values, ["203.0.113.5", "evil.example.com"])

    def test_apply_rule_action_preserves_custom_sources_and_global_excluded_values(self) -> None:
        # apply_rule_action used to rebuild AppConfig field-by-field instead
        # of via replace(), silently dropping custom_sources (pre-existing)
        # and global_excluded_values (introduced with the blacklist feature)
        # on every single add/save/delete-rule action — the single most
        # common action in the app.
        config = replace(
            default_config(),
            custom_sources=[CustomSourceConfig(name="my-feed", url="https://example.test/feed.txt")],
            global_excluded_values=["203.0.113.5"],
        )
        for form in [
            {"action": ["add_rule"], "new_reference_set": ["TEST_SET"], "new_rule_name": ["Test"]},
            {"action": ["save_rule"], "rule_index": ["0"]},
            {"action": ["delete_rule"], "rule_index": ["0"]},
        ]:
            updated = apply_rule_action(form, config)
            self.assertEqual(len(updated.custom_sources), 1, f"custom_sources lost on {form['action']}")
            self.assertEqual(
                updated.global_excluded_values, ["203.0.113.5"], f"global_excluded_values lost on {form['action']}"
            )

    def test_existing_config_is_migrated_to_new_builtin_sources(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="abuse_ch_feodo_ip_blocklist", enabled=True)],
            publish_rules=[],
            custom_sources=[CustomSourceConfig(name="my-feed", url="https://example.test/feed.txt")],
            global_excluded_values=["203.0.113.5"],
        )

        migrated = with_builtin_source_catalog(config)

        self.assertIn("cins_army_badguys", [source.name for source in migrated.sources])
        self.assertIn("firehol_level1", [source.name for source in migrated.sources])
        self.assertTrue(next(source for source in migrated.sources if source.name == "cins_army_badguys").enabled)
        # This migration runs on *every* config load (load_or_default_config
        # -> with_builtin_source_catalog) whenever the catalog has grown
        # since the config was saved — it must not drop unrelated fields.
        self.assertEqual(len(migrated.custom_sources), 1)
        self.assertEqual(migrated.global_excluded_values, ["203.0.113.5"])

    def test_mark_reference_sets_created_preserves_custom_sources_and_global_excluded_values(self) -> None:
        config = replace(
            default_config(),
            custom_sources=[CustomSourceConfig(name="my-feed", url="https://example.test/feed.txt")],
            global_excluded_values=["203.0.113.5"],
        )
        rule_name = config.publish_rules[0].name
        updated = mark_reference_sets_created(config, {rule_name})
        self.assertTrue(next(r for r in updated.publish_rules if r.name == rule_name).reference_set_created)
        self.assertEqual(len(updated.custom_sources), 1)
        self.assertEqual(updated.global_excluded_values, ["203.0.113.5"])

    def test_panel_tab_renders_todo_list_and_guided_flow(self) -> None:
        # AppConfig.__post_init__ always seeds at least the two default draft
        # rules when publish_rules is empty, so "no rules at all" isn't a
        # reachable state here — the todo list surfaces them as drafts instead.
        config = replace(default_config(), sources=[], output_dir="tests/.tmp_panel_state")
        rendered = render_panel_tab(config)

        self.assertIn("Yapılacaklar", rendered)
        self.assertIn("Nasıl çalışır", rendered)
        self.assertIn("Henüz aktif besleme yok", rendered)
        self.assertIn("kural taslak halinde", rendered)
        self.assertIn("Hiç tarama yapılmadı", rendered)

    def test_yayinla_tab_requires_qradar_publish_confirmation(self) -> None:
        # An isolated output_dir guarantees no last_scan.json cache exists
        # here regardless of what's actually been scanned in the real repo
        # state directory (render_yayinla_tab falls back to a cached
        # snapshot when preview is None, per Pass 6).
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_yayinla_confirm"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            rendered = render_yayinla_tab(config, {}, None)

            self.assertIn("Henüz tarama yapılmadı", rendered)
            self.assertNotIn("qradar_publish_confirm", rendered)

            preview = collect_preview(config, FakeSourceClient())
            scanned_rendered = render_yayinla_tab(config, {}, preview)

            self.assertIn("Yayın kapsamı", scanned_rendered)
            self.assertIn("qradar_publish_confirm", scanned_rendered)
            self.assertIn("Kapsamı gözden geçirdim", scanned_rendered)

            # A fresh POST-triggered scan writes a snapshot too; a later plain
            # GET (preview=None) should now render from that cache instead of
            # falling back to the empty state, clearly labeled as cached.
            save_scan_snapshot(config, preview)
            cached_rendered = render_yayinla_tab(config, {}, None)
            self.assertIn("Önbellek — son tarama:", cached_rendered)
            self.assertNotIn("Henüz tarama yapılmadı", cached_rendered)
            self.assertIn("Şimdi tara", cached_rendered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_yayinla_tab_warns_on_a_large_publish_batch(self) -> None:
        class HugeSourceClient:
            def fetch(self, source_config: SourceConfig) -> list[IOCRecord]:
                return [
                    IOCRecord(f"1.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256}", "ip", "huge-source", 90, "x")
                    for i in range(LARGE_PUBLISH_BATCH_THRESHOLD + 1)
                ]

        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="huge-source")],
            publish_rules=[
                PublishRule(
                    name="huge-rule",
                    indicator_type="ip",
                    reference_set="HUGE_IPS",
                    min_confidence=50,
                    min_source_matches=1,
                )
            ],
        )
        preview = collect_preview(config, HugeSourceClient())
        rendered = render_yayinla_tab(config, {}, preview)

        self.assertIn("Büyük hacim", rendered)
        self.assertIn("HUGE_IPS", rendered)

        small_config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
            publish_rules=[
                PublishRule(name="small-rule", indicator_type="ip", reference_set="SMALL_IPS", min_confidence=50)
            ],
        )
        small_preview = collect_preview(small_config, FakeSourceClient())
        small_rendered = render_yayinla_tab(small_config, {}, small_preview)
        self.assertNotIn("Büyük hacim", small_rendered)

    def test_yayin_kapsami_shows_disabled_rules_as_pasif_instead_of_hiding_them(self) -> None:
        # A disabled rule is the supported way to stage/preview a rule
        # without any risk of it publishing (evaluate_publish_rules skips
        # it entirely) -- it must stay visible here, not disappear, or an
        # operator has no way to confirm it's staged rather than missing.
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
            publish_rules=[
                PublishRule(name="active-rule", indicator_type="ip", reference_set="ACTIVE_IPS", enabled=True),
                PublishRule(name="staged-rule", indicator_type="domain", reference_set="STAGED_DOMAINS", enabled=False),
            ],
        )
        preview = collect_preview(config, FakeSourceClient())
        rendered = render_yayinla_tab(config, {}, preview)
        self.assertIn("staged-rule", rendered)
        self.assertIn("STAGED_DOMAINS", rendered)
        self.assertIn("Pasif", rendered)

    def test_filter_reference_rows_matches_indicator_or_source(self) -> None:
        rows = [
            ReferenceSetRow(value="8.8.8.8", source="feed-a"),
            ReferenceSetRow(value="example.com", source="phishing-feed"),
        ]

        self.assertEqual([row.value for row in filter_reference_rows(rows, "8.8")], ["8.8.8.8"])
        self.assertEqual([row.value for row in filter_reference_rows(rows, "phishing")], ["example.com"])

    def test_filter_managed_rules_by_target_type_lifecycle_and_search(self) -> None:
        rules = [
            PublishRule(
                name="High IP",
                indicator_type="ip",
                reference_set="CTI_IP_HIGH",
                target_name="primary",
                reference_set_created=True,
            ),
            PublishRule(
                name="High Domain",
                indicator_type="domain",
                reference_set="CTI_DOMAIN_HIGH",
                target_name="primary",
                reference_set_created=False,
            ),
            PublishRule(
                name="Secondary IP",
                indicator_type="ip",
                reference_set="CTI_IP_SECONDARY",
                target_name="secondary",
                reference_set_created=False,
            ),
        ]

        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "", "", "", "")],
            ["High IP", "High Domain", "Secondary IP"],
        )
        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "secondary", "", "", "")],
            ["Secondary IP"],
        )
        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "", "domain", "", "")],
            ["High Domain"],
        )
        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "", "", "locked", "")],
            ["High IP"],
        )
        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "", "", "draft", "")],
            ["High Domain", "Secondary IP"],
        )
        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "", "", "", "secondary")],
            ["Secondary IP"],
        )
        self.assertEqual(
            [rule.name for rule in filter_managed_rules(rules, "primary", "ip", "locked", "")],
            ["High IP"],
        )

    def test_target_is_configured_detects_placeholder_url_and_missing_token(self) -> None:
        # Isolated inline rather than via class-wide setUp/tearDown -- this
        # is the only test in this large, mostly-DB-free class that needs
        # QRADAR_CTI_SYNC_DB_PATH isolation (encrypt_token()'s key file is
        # derived from it; see secrets._key_path's docstring), and scoping
        # that to every other unrelated test here would be a much bigger
        # blast radius than this one test needs.
        from qradar_cti_sync.secrets import encrypt_token

        temp_dir = Path(tempfile.mkdtemp(prefix="qcs_target_configured_test_"))
        original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(temp_dir / "app.db")
        try:
            configured = Instance(name="primary", base_url="https://qradar.corp.local")
            configured.encrypted_token = encrypt_token("s3cr3t")
            placeholder_url = Instance(name="draft", base_url="https://qradar.example.local")
            placeholder_url.encrypted_token = encrypt_token("s3cr3t")
            missing_token = Instance(name="draft2", base_url="https://qradar.corp.local")  # no token set
            empty_url = Instance(name="empty", base_url="")
            empty_url.encrypted_token = encrypt_token("s3cr3t")

            self.assertTrue(target_is_configured(configured))
            self.assertFalse(target_is_configured(placeholder_url))
            self.assertFalse(target_is_configured(missing_token))
            self.assertFalse(target_is_configured(empty_url))

            self.assertEqual(target_readiness_issue(configured), "")
            self.assertEqual(target_readiness_issue(placeholder_url), "url")
            self.assertEqual(target_readiness_issue(missing_token), "token")
            self.assertEqual(target_readiness_issue(empty_url), "url")
        finally:
            if original_db_path is None:
                os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
            else:
                os.environ["QRADAR_CTI_SYNC_DB_PATH"] = original_db_path
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_add_custom_source_rejects_missing_fields_and_name_collisions(self) -> None:
        config = default_config()
        config, message = add_custom_source(config, {})
        self.assertIn("isim ve URL gerekli", message)
        self.assertEqual(config.custom_sources, [])

        config, message = add_custom_source(
            config, {"new_custom_name": ["feed1"], "new_custom_url": ["not-a-url"]}
        )
        self.assertIn("http://", message)
        self.assertEqual(config.custom_sources, [])

        config, message = add_custom_source(
            config,
            {
                "new_custom_name": ["cins_army_badguys"],
                "new_custom_url": ["https://example.test/feed.txt"],
            },
        )
        self.assertIn("zaten var", message)
        self.assertEqual(config.custom_sources, [])

    def test_add_update_and_delete_custom_source_round_trip(self) -> None:
        config = default_config()
        config, message = add_custom_source(
            config,
            {
                "new_custom_name": ["my-feed"],
                "new_custom_url": ["https://example.test/feed.txt"],
                "new_custom_format": ["plain"],
                "new_custom_hint": ["ip"],
                "new_custom_weight": ["70"],
                "new_custom_interval": ["1800"],
            },
        )
        self.assertIn("beslemesi eklendi", message)
        self.assertEqual(len(config.custom_sources), 1)
        self.assertEqual(config.custom_sources[0].name, "my-feed")
        self.assertEqual(config.custom_sources[0].weight, 70)

        config = update_custom_source(
            config,
            {"custom_source_name": ["my-feed"], "custom_weight": ["90"], "custom_interval": ["3600"]},
        )
        self.assertEqual(config.custom_sources[0].weight, 90)
        self.assertEqual(config.custom_sources[0].interval_seconds, 3600)
        self.assertFalse(config.custom_sources[0].enabled)

        config = delete_custom_source(config, "my-feed")
        self.assertEqual(config.custom_sources, [])

    def test_enabled_source_count_includes_enabled_custom_sources(self) -> None:
        config = default_config()
        baseline = enabled_source_count(config)
        config, _ = add_custom_source(
            config,
            {"new_custom_name": ["extra-feed"], "new_custom_url": ["https://example.test/feed.txt"]},
        )
        self.assertEqual(enabled_source_count(config), baseline + 1)

        config = replace(config, custom_sources=[replace(config.custom_sources[0], enabled=False)])
        self.assertEqual(enabled_source_count(config), baseline)

    def test_enabled_source_count_ignores_orphaned_builtin_entries(self) -> None:
        config = default_config()
        baseline = enabled_source_count(config)
        config = replace(
            config,
            sources=[*config.sources, SourceConfig(name="a_removed_catalog_source", enabled=True)],
        )
        self.assertEqual(enabled_source_count(config), baseline)


class SourceCountFilterTests(unittest.TestCase):
    """Covers the source-count/overlap trust model that replaced confidence
    gating: the shared source picker, the scan snapshot it reads from, the
    CTI Verisi browse/filter screen, and turning a filter into a rule."""

    def test_render_kaynak_secici_lists_builtin_and_enabled_custom_sources(self) -> None:
        config = replace(
            default_config(),
            custom_sources=[
                CustomSourceConfig(name="my-enabled-feed", url="https://example.test/a.txt", enabled=True),
                CustomSourceConfig(name="my-disabled-feed", url="https://example.test/b.txt", enabled=False),
            ],
        )
        rendered = render_kaynak_secici(
            config, ["cins_army_badguys"], 2,
            checkbox_name="rule_sources", count_field_name="rule_min_source_matches",
            element_id_prefix="test-picker", use_hidden_join=False,
        )
        self.assertIn("cins_army_badguys", rendered)
        self.assertIn("my-enabled-feed", rendered)
        self.assertNotIn("my-disabled-feed", rendered)
        self.assertIn('value="cins_army_badguys" checked', rendered)
        self.assertIn('name="rule_sources"', rendered)
        # POST mode: no hidden join field, checkboxes carry the name directly.
        self.assertNotIn("test-picker-join", rendered)

    def test_render_kaynak_secici_get_mode_uses_hidden_join_field(self) -> None:
        config = default_config()
        rendered = render_kaynak_secici(
            config, ["cins_army_badguys", "firehol_level1"], 2,
            checkbox_name="list_sources", count_field_name="list_min_count",
            element_id_prefix="test-picker", use_hidden_join=True,
        )
        self.assertIn('id="test-picker-join" name="list_sources" value="cins_army_badguys,firehol_level1"', rendered)
        # GET mode: checkboxes themselves must not carry the field name
        # (repeated same-name query params get flattened to one value by
        # do_GET's parse_qs, so only the joined hidden field is safe).
        checkbox_section = rendered.split('id="test-picker-join"')[0]
        self.assertNotIn('name="list_sources"', checkbox_section)

    def test_scan_snapshot_round_trips_through_disk(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_snapshot_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            self.assertIsNone(load_scan_snapshot(config))

            preview = PreviewResult(
                source_counts={}, source_errors={},
                unique={
                    "ip": [AggregatedIOC("8.8.8.8", "ip", 0, {"cins_army_badguys", "firehol_level1"})],
                    "domain": [AggregatedIOC("evil.example.com", "domain", 0, {"openphish_feed"})],
                },
                rule_matches={},
            )
            save_scan_snapshot(config, preview)
            snapshot = load_scan_snapshot(config)
            self.assertIsNotNone(snapshot)
            assert snapshot is not None
            self.assertEqual(
                snapshot["ip"],
                [{"value": "8.8.8.8", "sources": ["cins_army_badguys", "firehol_level1"]}],
            )
            self.assertEqual(snapshot["domain"], [{"value": "evil.example.com", "sources": ["openphish_feed"]}])
            self.assertIn("scanned_at", snapshot)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_scan_snapshot_first_seen_carries_forward_and_self_prunes(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_snapshot_first_seen"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            write_scan_snapshot(
                config, [AggregatedIOC("8.8.8.8", "ip", 0, {"a"}), AggregatedIOC("1.1.1.1", "ip", 0, {"a"})], []
            )
            first_snapshot = load_scan_snapshot(config)
            assert first_snapshot is not None
            original_first_seen = first_snapshot["first_seen"]["8.8.8.8"]

            # Second scan: 8.8.8.8 is still there (should keep its original
            # first_seen), 1.1.1.1 dropped out of every feed (should be
            # pruned, not linger forever), 9.9.9.9 is genuinely new.
            write_scan_snapshot(
                config, [AggregatedIOC("8.8.8.8", "ip", 0, {"a"}), AggregatedIOC("9.9.9.9", "ip", 0, {"a"})], []
            )
            second_snapshot = load_scan_snapshot(config)
            assert second_snapshot is not None
            self.assertEqual(second_snapshot["first_seen"]["8.8.8.8"], original_first_seen)
            self.assertIn("9.9.9.9", second_snapshot["first_seen"])
            self.assertNotIn("1.1.1.1", second_snapshot["first_seen"])
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_load_scan_snapshot_as_preview_reconstructs_and_estimates_rule_matches(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_snapshot_preview"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(
                default_config(),
                output_dir=str(temp_dir),
                publish_rules=[
                    PublishRule(
                        name="Two sources",
                        indicator_type="ip",
                        reference_set="CTI_IP_TWO",
                        min_source_matches=2,
                        source_names=["a", "b"],
                    ),
                    PublishRule(
                        name="Disabled rule",
                        indicator_type="ip",
                        reference_set="CTI_IP_DISABLED",
                        enabled=False,
                    ),
                ],
            )
            self.assertIsNone(load_scan_snapshot_as_preview(config))

            preview = PreviewResult(
                source_counts={}, source_errors={},
                unique={
                    "ip": [
                        AggregatedIOC("in-both", "ip", 0, {"a", "b"}),
                        AggregatedIOC("only-a", "ip", 0, {"a"}),
                    ],
                    "domain": [],
                },
                rule_matches={},
            )
            save_scan_snapshot(config, preview)

            result = load_scan_snapshot_as_preview(config)
            self.assertIsNotNone(result)
            assert result is not None
            reconstructed, scanned_at = result
            self.assertGreater(scanned_at, 0)
            self.assertEqual({item.value for item in reconstructed.unique["ip"]}, {"in-both", "only-a"})
            self.assertEqual([item.value for item in reconstructed.rule_matches["Two sources"]], ["in-both"])
            self.assertNotIn("Disabled rule", reconstructed.rule_matches)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_filter_snapshot_items_supports_and_and_minimum_count(self) -> None:
        snapshot = {
            "ip": [
                {"value": "in-both", "sources": ["a", "b"]},
                {"value": "only-a", "sources": ["a"]},
                {"value": "in-three", "sources": ["a", "b", "c"]},
            ],
            "domain": [{"value": "some.example", "sources": ["a"]}],
        }
        # "in A and B": required=[a,b], min=2 -> AND semantics.
        and_matches = filter_snapshot_items(snapshot, "ip", ["a", "b"], 2, "")
        self.assertEqual({i["value"] for i in and_matches}, {"in-both", "in-three"})

        # "at least 3 of any": no required sources, min=3.
        count_matches = filter_snapshot_items(snapshot, "ip", [], 3, "")
        self.assertEqual({i["value"] for i in count_matches}, {"in-three"})

        # Type filter narrows to domain only regardless of source filters.
        domain_matches = filter_snapshot_items(snapshot, "domain", [], 1, "")
        self.assertEqual({i["value"] for i in domain_matches}, {"some.example"})

        # Empty indicator_type ("hepsi") returns both types.
        all_matches = filter_snapshot_items(snapshot, "", [], 1, "")
        self.assertEqual(len(all_matches), 4)

    def test_cti_verisi_tab_shows_empty_state_without_a_snapshot(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_cti_verisi_empty"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            rendered = render_cti_verisi_tab(config, {})
            self.assertIn("Henüz tarama yapılmadı", rendered)
            self.assertIn('name="action" value="tara"', rendered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_cti_verisi_tab_filters_a_saved_snapshot(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_cti_verisi_filtered"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            preview = PreviewResult(
                source_counts={}, source_errors={},
                unique={
                    "ip": [
                        AggregatedIOC("8.8.8.8", "ip", 0, {"cins_army_badguys", "firehol_level1"}),
                        AggregatedIOC("1.1.1.1", "ip", 0, {"cins_army_badguys"}),
                    ],
                    "domain": [],
                },
                rule_matches={},
            )
            save_scan_snapshot(config, preview)

            unfiltered = render_cti_verisi_tab(config, {})
            self.assertIn("8.8.8.8", unfiltered)
            self.assertIn("1.1.1.1", unfiltered)

            filtered = render_cti_verisi_tab(
                config,
                {"list_type": "ip", "list_sources": "cins_army_badguys,firehol_level1", "list_min_count": "2"},
            )
            self.assertIn("8.8.8.8", filtered)
            self.assertNotIn("1.1.1.1", filtered)
            # A specific type is selected, so saving as a rule must be reachable.
            self.assertNotIn('title="Kural her zaman', filtered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_cti_verisi_row_shows_exclude_action_or_current_excluded_state(self) -> None:
        item = {"value": "8.8.8.8", "type": "ip", "sources": ["cins_army_badguys"]}
        not_excluded = render_cti_deger_satiri(item, False)
        self.assertIn("Hariç tut", not_excluded)
        self.assertIn('name="action" value="add_global_excluded_value"', not_excluded)
        self.assertNotIn("Dışlandı", not_excluded)

        excluded = render_cti_deger_satiri(item, True)
        self.assertIn("Dışlandı", excluded)
        self.assertIn('name="action" value="remove_global_excluded_value"', excluded)
        self.assertNotIn("Hariç tut", excluded)

    def test_cti_verisi_tab_marks_rows_that_are_globally_excluded(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_cti_verisi_exclude"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir), global_excluded_values=["8.8.8.8"])
            preview = PreviewResult(
                source_counts={}, source_errors={},
                unique={"ip": [AggregatedIOC("8.8.8.8", "ip", 0, {"cins_army_badguys"})], "domain": []},
                rule_matches={},
            )
            save_scan_snapshot(config, preview)
            rendered = render_cti_verisi_tab(config, {})
            self.assertIn("Dışlandı", rendered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_add_rule_from_filter_creates_a_correctly_scoped_rule(self) -> None:
        config = default_config()
        updated, message = add_rule_from_filter(
            config,
            {
                "new_rule_name": ["İki beslemede görülenler"],
                "new_reference_set": ["CTI_IP_FROM_FILTER"],
                "filter_type": ["ip"],
                "filter_sources": ["cins_army_badguys,firehol_level1"],
                "filter_min_count": ["2"],
            },
        )
        self.assertIn("CTI Verisi filtresinden oluşturuldu", message)
        new_rule = updated.publish_rules[-1]
        self.assertEqual(new_rule.indicator_type, "ip")
        self.assertEqual(new_rule.reference_set, "CTI_IP_FROM_FILTER")
        self.assertEqual(sorted(new_rule.source_names), ["cins_army_badguys", "firehol_level1"])
        self.assertEqual(new_rule.min_source_matches, 2)

    def test_add_rule_from_filter_requires_name_and_reference_set(self) -> None:
        config = default_config()
        updated, message = add_rule_from_filter(config, {"filter_type": ["ip"]})
        self.assertIn("gerekli", message)
        self.assertEqual(updated.publish_rules, config.publish_rules)

    def test_collect_preview_drops_globally_excluded_values_from_rule_matches_only(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
            publish_rules=[
                PublishRule(
                    name="ip-two-sources", indicator_type="ip",
                    reference_set="IP_TWO_SOURCES", min_source_matches=2,
                ),
            ],
            global_excluded_values=["8.8.8.8"],
        )
        preview = collect_preview(config, FakeSourceClient())
        # Still visible as raw collected intel...
        self.assertIn("8.8.8.8", [item.value for item in preview.unique["ip"]])
        # ...but never counted as something a rule would publish.
        self.assertNotIn("8.8.8.8", [item.value for item in preview.rule_matches["ip-two-sources"]])

    def test_add_and_remove_global_excluded_value(self) -> None:
        config = default_config()
        excluded = add_global_excluded_value(config, "  203.0.113.5  ")
        self.assertEqual(excluded.global_excluded_values, ["203.0.113.5"])
        # Blank input is a no-op, not an empty-string entry.
        self.assertEqual(add_global_excluded_value(config, "   ").global_excluded_values, [])
        restored = remove_global_excluded_value(excluded, "203.0.113.5")
        self.assertEqual(restored.global_excluded_values, [])

    def test_render_gelismis_tab_shows_global_exclusion_list(self) -> None:
        config = replace(default_config(), global_excluded_values=["203.0.113.5"])
        rendered = render_gelismis_tab(config, {})
        self.assertIn("Kalıcı dışlama listesi (1)", rendered)
        self.assertIn("203.0.113.5", rendered)
        self.assertIn("remove_global_excluded_value", rendered)


class ReferansSetleriAccordionTests(unittest.TestCase):
    def _config_with_file_content(self, temp_dir: Path) -> AppConfig:
        output_path = temp_dir / "published.txt"
        output_path.write_text(
            "[High IP -> primary/CTI_IP_HIGH]\n8.8.8.8\n1.1.1.1\n", encoding="utf-8"
        )
        return replace(
            default_config(),
            output_dir=str(temp_dir),
            publish_mode="file",
            file_output_path=str(output_path),
            publish_rules=[
                PublishRule(
                    name="High IP", indicator_type="ip", reference_set="CTI_IP_HIGH", reference_set_created=True
                )
            ],
        )

    def test_list_view_renders_a_toggle_button_and_empty_detail_slot(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_referans_list"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = self._config_with_file_content(temp_dir)
            rendered = render_referans_setleri_tab(config, {})
            self.assertIn('class="referans-ac-kapa"', rendered)
            self.assertIn('id="referans-detay-CTI_IP_HIGH"', rendered)
            self.assertIn('class="referans-detay-satiri" style="display:none"', rendered)
            self.assertNotIn("8.8.8.8", rendered)  # values only load lazily, not in the list view
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_ttl_note_shown_only_in_qradar_publish_mode(self) -> None:
        rule = PublishRule(
            name="Test Rule", indicator_type="ip", reference_set="TEST_SET",
            time_to_live="7 days", timeout_type="LAST_SEEN",
        )
        qradar_config = replace(default_config(), publish_mode="qradar", publish_rules=[rule])
        rendered_qradar = render_referans_seti_detay_govde(qradar_config, rule, {}, False)
        self.assertIn("Bu set için: 7 days, son görülmeden itibaren", rendered_qradar)

        # File mode has no QRadar-side TTL/expiry — the note would be
        # misleading (nothing is talking to QRadar), so it must not appear.
        file_config = replace(default_config(), publish_mode="file", publish_rules=[rule])
        rendered_file = render_referans_seti_detay_govde(file_config, rule, {}, False)
        self.assertNotIn("QRadar bir değeri", rendered_file)

    def test_full_detail_view_has_page_header_and_no_ajax_target(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_referans_full"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = self._config_with_file_content(temp_dir)
            rendered = render_referans_setleri_tab(config, {"set": "CTI_IP_HIGH"})
            self.assertIn("page-header", rendered)
            self.assertIn("Geri</a>", rendered)
            self.assertIn("8.8.8.8", rendered)
            self.assertNotIn("data-target", rendered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_fragment_view_omits_page_chrome_and_carries_ajax_target(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_referans_fragment"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = self._config_with_file_content(temp_dir)
            rendered = render_referans_setleri_tab(config, {"set": "CTI_IP_HIGH", "fragment": "1"})
            self.assertNotIn("page-header", rendered)
            self.assertNotIn("Geri</a>", rendered)
            self.assertIn("8.8.8.8", rendered)
            self.assertIn('data-target="#referans-detay-CTI_IP_HIGH"', rendered)
            self.assertIn('name="fragment" value="1"', rendered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class WebServerTransportTests(unittest.TestCase):
    """Covers the hybrid transport: a plain request gets a full HTML page,
    a request carrying X-SOC-Fetch gets the {tab, message, panel_html} JSON
    envelope used for no-reload tab switches and form submits."""

    @classmethod
    def setUpClass(cls) -> None:
        os.environ.pop("QRADAR_CTI_SYNC_UI_PASSWORD", None)
        cls.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_web_test_"))
        # auth_required() now also checks for a DB-stored admin credential
        # when the env var is absent (see CredentialsAuthTests) -- isolate
        # this class's DB path so it can never accidentally pick up a
        # credential left behind by another test or a real local dev run
        # against the default state/qradar_cti_sync.db path.
        cls._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(cls.temp_dir / "app.db")
        cls.config_path = cls.temp_dir / "config.json"
        config = replace(
            default_config(),
            sources=[],
            publish_rules=[],
            publish_mode="file",
            output_dir=str(cls.temp_dir / "state"),
            file_output_path=str(cls.temp_dir / "state" / "published.txt"),
        )
        save_config(config, cls.config_path)

        class Handler(WebHandler):
            app_config_path = cls.config_path

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        if cls._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = cls._original_db_path
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def _connection(self) -> http.client.HTTPConnection:
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)

    def test_plain_request_without_header_returns_full_html_page(self) -> None:
        conn = self._connection()
        try:
            conn.request("GET", "/?tab=kurallar")
            response = conn.getresponse()
            body = response.read().decode("utf-8")
        finally:
            conn.close()

        self.assertEqual(response.status, 200)
        self.assertIn("text/html", response.getheader("Content-Type", ""))
        self.assertTrue(body.startswith("<!doctype html>"))
        self.assertIn('id="tab-kurallar" class="tab-panel active"', body)
        self.assertIn("Kurallar", body)

    def test_ajax_request_with_header_returns_json_envelope(self) -> None:
        conn = self._connection()
        try:
            conn.request("GET", "/?tab=kurallar", headers={"X-SOC-Fetch": "1"})
            response = conn.getresponse()
            body = response.read().decode("utf-8")
        finally:
            conn.close()

        self.assertEqual(response.status, 200)
        self.assertIn("application/json", response.getheader("Content-Type", ""))
        payload = json.loads(body)
        self.assertEqual(set(payload.keys()), {"tab", "message", "panel_html"})
        self.assertEqual(payload["tab"], "kurallar")
        self.assertIn("Kurallar", payload["panel_html"])
        # A JSON fragment must never be a full document.
        self.assertNotIn("<!doctype html>", payload["panel_html"])

    def test_ajax_post_action_returns_json_envelope_with_message(self) -> None:
        body = "tab=gelismis&action=save_scheduler"
        conn = self._connection()
        try:
            conn.request(
                "POST",
                "/",
                body=body,
                headers={
                    "X-SOC-Fetch": "1",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(body)),
                },
            )
            response = conn.getresponse()
            response_body = response.read().decode("utf-8")
        finally:
            conn.close()

        self.assertEqual(response.status, 200)
        payload = json.loads(response_body)
        self.assertEqual(payload["tab"], "gelismis")
        self.assertIn("Zamanlayıcı ayarı kaydedildi", payload["message"])

        # The centralized do_POST audit hook must have appended a matching
        # entry to the real (append-only, file-backed) audit log -- not just
        # produced a UI toast message.
        audit_log = self.temp_dir / "state" / "audit_log.jsonl"
        self.assertTrue(audit_log.exists())
        last_entry = json.loads(audit_log.read_text(encoding="utf-8").strip().splitlines()[-1])
        self.assertEqual(last_entry["action"], "save_scheduler")
        self.assertIn("Zamanlayıcı ayarı kaydedildi", last_entry["detail"])

    def test_unknown_tab_falls_back_to_panel(self) -> None:
        conn = self._connection()
        try:
            conn.request("GET", "/?tab=not-a-real-tab", headers={"X-SOC-Fetch": "1"})
            response = conn.getresponse()
            body = response.read().decode("utf-8")
        finally:
            conn.close()

        payload = json.loads(body)
        self.assertEqual(payload["tab"], "panel")


class BackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_backup"
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        self.temp_dir.mkdir(parents=True)
        self.backup_dir = self.temp_dir / "backups"
        os.environ["QRADAR_CTI_SYNC_BACKUP_DIR"] = str(self.backup_dir)

    def tearDown(self) -> None:
        os.environ.pop("QRADAR_CTI_SYNC_BACKUP_DIR", None)
        os.environ.pop("QRADAR_CTI_SYNC_BACKUP_ENABLED", None)
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_backup_config_once_returns_none_for_a_missing_config(self) -> None:
        missing = self.temp_dir / "does_not_exist.json"
        self.assertIsNone(backup_config_once(missing))

    def test_backup_config_once_copies_the_file_byte_for_byte(self) -> None:
        config_path = self.temp_dir / "qradar_cti_sync.json"
        config_path.write_text('{"marker": "original"}', encoding="utf-8")
        destination = backup_config_once(config_path)
        self.assertIsNotNone(destination)
        assert destination is not None
        self.assertTrue(destination.exists())
        self.assertEqual(destination.read_text(encoding="utf-8"), '{"marker": "original"}')
        self.assertTrue(destination.name.startswith("qradar_cti_sync-"))

    def test_prune_old_backups_keeps_only_the_newest_30(self) -> None:
        config_path = self.temp_dir / "qradar_cti_sync.json"
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        # Lexicographically-sortable fake timestamps, oldest to newest.
        for i in range(35):
            stamp = f"{i:04d}0101T000000Z"
            (self.backup_dir / f"qradar_cti_sync-{stamp}.json").write_text("{}", encoding="utf-8")

        _prune_old_backups(self.backup_dir, config_path)

        remaining = sorted(p.name for p in self.backup_dir.glob("qradar_cti_sync-*.json"))
        self.assertEqual(len(remaining), 30)
        # The 5 oldest (0000-0004) must be the ones pruned.
        self.assertNotIn("qradar_cti_sync-00000101T000000Z.json", remaining)
        self.assertIn("qradar_cti_sync-00340101T000000Z.json", remaining)

    def test_backups_enabled_parses_common_truthy_values(self) -> None:
        for value in ["1", "true", "True", "yes", "on"]:
            os.environ["QRADAR_CTI_SYNC_BACKUP_ENABLED"] = value
            self.assertTrue(_backups_enabled(), f"expected {value!r} to be truthy")
        for value in ["0", "false", "", "no"]:
            os.environ["QRADAR_CTI_SYNC_BACKUP_ENABLED"] = value
            self.assertFalse(_backups_enabled(), f"expected {value!r} to be falsy")
        os.environ.pop("QRADAR_CTI_SYNC_BACKUP_ENABLED", None)
        self.assertFalse(_backups_enabled())


class AuditLogTests(unittest.TestCase):
    def test_append_and_load_round_trips_newest_first(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_audit_log"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            self.assertEqual(load_audit_entries(config), [])

            append_audit_entry(config, "admin", "save_rule", "Kural kaydedildi")
            append_audit_entry(config, "admin", "tara", "Tarama tamamlandı")

            entries = load_audit_entries(config)
            self.assertEqual(len(entries), 2)
            # Newest first.
            self.assertEqual(entries[0]["action"], "tara")
            self.assertEqual(entries[1]["action"], "save_rule")
            self.assertEqual(entries[0]["actor"], "admin")
            self.assertIn("ts", entries[0])
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_load_audit_entries_respects_limit(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_audit_log_limit"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            for i in range(5):
                append_audit_entry(config, "admin", f"action-{i}", "detail")
            entries = load_audit_entries(config, limit=2)
            self.assertEqual(len(entries), 2)
            # Still newest first even when capped.
            self.assertEqual(entries[0]["action"], "action-4")
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_filter_audit_entries_by_action_and_search(self) -> None:
        entries = [
            {"ts": 1, "actor": "admin", "action": "save_rule", "detail": "Primary High IP kaydedildi"},
            {"ts": 2, "actor": "admin", "action": "tara", "detail": "Tarama tamamlandı"},
            {"ts": 3, "actor": "other-user", "action": "save_rule", "detail": "Secondary kaydedildi"},
        ]
        self.assertEqual(len(filter_audit_entries(entries, "save_rule", "")), 2)
        self.assertEqual(len(filter_audit_entries(entries, "", "primary")), 1)
        self.assertEqual(len(filter_audit_entries(entries, "", "other-user")), 1)
        self.assertEqual(len(filter_audit_entries(entries, "save_rule", "other-user")), 1)

    def test_render_audit_tab_shows_entries_and_action_options(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_audit_render"
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            config = replace(default_config(), output_dir=str(temp_dir))
            append_audit_entry(config, "admin", "save_rule", "Primary High IP kaydedildi")
            rendered = render_audit_tab(config, {})
            self.assertIn("Primary High IP kaydedildi", rendered)
            self.assertIn("save_rule", rendered)
            self.assertIn("admin", rendered)

            filtered = render_audit_tab(config, {"audit_search": "nonexistent-value"})
            self.assertIn("Kayıt yok", filtered)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class AuthTests(unittest.TestCase):
    """Covers the username+password login gate (separate server instance
    from WebServerTransportTests, which deliberately runs with auth off)."""

    @classmethod
    def setUpClass(cls) -> None:
        os.environ["QRADAR_CTI_SYNC_UI_USERNAME"] = "test-admin"
        os.environ["QRADAR_CTI_SYNC_UI_PASSWORD"] = "test-secret"
        cls.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_auth_test_"))
        cls.config_path = cls.temp_dir / "config.json"
        config = replace(
            default_config(),
            sources=[],
            publish_rules=[],
            publish_mode="file",
            output_dir=str(cls.temp_dir / "state"),
            file_output_path=str(cls.temp_dir / "state" / "published.txt"),
        )
        save_config(config, cls.config_path)

        class Handler(WebHandler):
            app_config_path = cls.config_path

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        shutil.rmtree(cls.temp_dir, ignore_errors=True)
        os.environ.pop("QRADAR_CTI_SYNC_UI_USERNAME", None)
        os.environ.pop("QRADAR_CTI_SYNC_UI_PASSWORD", None)

    def _connection(self) -> http.client.HTTPConnection:
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)

    def _login(self, username: str, password: str) -> http.client.HTTPResponse:
        body = f"username={username}&password={password}"
        conn = self._connection()
        conn.request(
            "POST",
            "/login",
            body=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": str(len(body)),
            },
        )
        response = conn.getresponse()
        response.read()
        conn.close()
        return response

    def test_root_without_session_shows_login_page(self) -> None:
        conn = self._connection()
        conn.request("GET", "/")
        response = conn.getresponse()
        body = response.read().decode("utf-8")
        conn.close()
        self.assertIn("Kullanıcı adı", body)
        self.assertIn('name="username"', body)

    def test_correct_username_and_password_creates_session(self) -> None:
        response = self._login("test-admin", "test-secret")
        self.assertEqual(response.status, 302)
        cookie = response.getheader("Set-Cookie", "")
        self.assertIn("qcs_session=", cookie)

    def test_wrong_username_with_correct_password_is_rejected(self) -> None:
        response = self._login("someone-else", "test-secret")
        self.assertEqual(response.status, 200)
        self.assertIsNone(response.getheader("Set-Cookie"))

    def test_correct_username_with_wrong_password_is_rejected(self) -> None:
        response = self._login("test-admin", "wrong-password")
        self.assertEqual(response.status, 200)
        self.assertIsNone(response.getheader("Set-Cookie"))

    def test_session_cookie_grants_access_to_the_app(self) -> None:
        response = self._login("test-admin", "test-secret")
        cookie = response.getheader("Set-Cookie", "").split(";")[0]

        conn = self._connection()
        conn.request("GET", "/?tab=panel", headers={"Cookie": cookie})
        authenticated_response = conn.getresponse()
        body = authenticated_response.read().decode("utf-8")
        conn.close()

        self.assertEqual(authenticated_response.status, 200)
        self.assertNotIn("Kullanıcı adı", body)
        self.assertIn('id="tab-panel" class="tab-panel active"', body)


def _fake_response(status: int, body: str):
    response = MagicMock()
    response.status = status
    response.read.return_value = body.encode("utf-8")
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


class TumReferansSetleriTests(unittest.TestCase):
    """The "Tüm Referans Setleri" tab -- instance-scoped reference-set
    listing/management, genuinely separate from the rule-scoped Referans
    Setleri tab covered by ReferansSetleriAccordionTests above. Mocks
    urlopen at both client modules (qradar.py's QRadarClient for
    create/add/delete, cre_compare.qradar_analytics_client's
    QRadarAnalyticsClient for the live "which sets exist" listing) --
    same pattern test_qradar.py and test_cre_qradar_analytics_client.py
    already use, so no real network calls happen."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_tum_refset_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")
        with default_session_factory()() as session:
            instance = add_or_update_instance(session, name="lab1", base_url="https://qradar-lab.local")
            set_instance_token(session, instance, "s3cr3t")
            session.commit()

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_list_instances_reflects_the_shared_registry(self) -> None:
        self.assertEqual([i.name for i in _list_instances()], ["lab1"])

    def test_fetch_instance_reference_sets_reports_missing_token(self) -> None:
        instance = _list_instances()[0]
        clear_instance_token(instance)
        sets, error = _fetch_instance_reference_sets(instance)
        self.assertEqual(sets, [])
        self.assertIn("Token ayarlanmadı", error)

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_fetch_instance_reference_sets_returns_live_list(self, mock_urlopen) -> None:
        payload = [{"name": "SET_A", "element_type": "IP", "number_of_elements": 3, "time_to_live": "7 days"}]
        mock_urlopen.return_value = _fake_response(200, json.dumps(payload))
        instance = _list_instances()[0]
        sets, error = _fetch_instance_reference_sets(instance)
        self.assertEqual(error, "")
        self.assertEqual(sets[0]["name"], "SET_A")

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_render_liste_shows_instance_picker_and_fetched_sets(self, mock_urlopen) -> None:
        payload = [{"name": "SET_A", "element_type": "IP", "number_of_elements": 3, "time_to_live": "7 days"}]
        mock_urlopen.return_value = _fake_response(200, json.dumps(payload))
        rendered = render_tum_referans_setleri_liste({"instance": "lab1"})
        self.assertIn("lab1", rendered)
        self.assertIn("SET_A", rendered)
        self.assertIn("3", rendered)

    def test_render_liste_with_no_instances_shows_empty_state(self) -> None:
        with default_session_factory()() as session:
            from qradar_cti_sync.instance_registry import delete_instance

            delete_instance(session, "lab1")
            session.commit()
        rendered = render_tum_referans_setleri_liste({})
        self.assertIn("Henüz QRadar hedefi eklenmedi", rendered)

    def test_render_instance_referans_seti_satiri_includes_instance_dataset(self) -> None:
        row = render_instance_referans_seti_satiri("lab1", {"name": "SET_A", "element_type": "IP"})
        self.assertIn('data-instance="lab1"', row)
        self.assertIn('data-tab="tum-referans-setleri"', row)

    def test_tab_dispatch_routes_to_list_or_detail_based_on_params(self) -> None:
        with patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen") as mock_urlopen:
            mock_urlopen.return_value = _fake_response(200, "[]")
            list_html = render_tum_referans_setleri_tab(default_config(), {})
            self.assertIn("Tüm Referans Setleri", list_html)

        with patch("qradar_cti_sync.qradar.urlopen") as mock_urlopen:
            mock_urlopen.return_value = _fake_response(200, json.dumps({"name": "SET_A", "data": []}))
            detail_html = render_tum_referans_setleri_tab(default_config(), {"instance": "lab1", "set": "SET_A"})
            self.assertIn("SET_A", detail_html)

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_create_instance_reference_set_creates_and_reports_success(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        instance = _list_instances()[0]
        message = create_instance_reference_set(instance, "NEW_SET", "IP", "7 days")
        self.assertEqual(message, "NEW_SET oluşturuldu")

    def test_create_instance_reference_set_requires_a_name(self) -> None:
        instance = _list_instances()[0]
        message = create_instance_reference_set(instance, "", "IP", None)
        self.assertEqual(message, "Referans seti adı gerekli")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_add_instance_reference_values_falls_back_to_domain_parsing(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        instance = _list_instances()[0]
        message = add_instance_reference_values(instance, "SET_A", "evil.example.com")
        self.assertIn("1 değer eklendi", message)

    def test_add_instance_reference_values_rejects_when_nothing_valid(self) -> None:
        instance = _list_instances()[0]
        message = add_instance_reference_values(instance, "SET_A", "not a valid value !!!")
        self.assertEqual(message, "Geçerli bir değer girilmedi")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_instance_reference_value_reports_success(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        instance = _list_instances()[0]
        message = delete_instance_reference_value(instance, "SET_A", "1.1.1.1")
        self.assertEqual(message, "1.1.1.1 silindi (SET_A)")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_instance_reference_set_reports_success(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        instance = _list_instances()[0]
        message = delete_instance_reference_set(instance, "SET_A")
        self.assertEqual(message, "SET_A silindi")

    def test_actions_raise_a_clear_error_when_no_token_is_configured(self) -> None:
        instance = _list_instances()[0]
        clear_instance_token(instance)
        with self.assertRaises(ValueError):
            delete_instance_reference_set(instance, "SET_A")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_handle_post_action_create_lands_on_the_new_sets_detail_view(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        config_path = self.temp_dir / "config.json"
        save_config(default_config(), config_path)
        form = {
            "tab": ["tum-referans-setleri"],
            "instance": ["lab1"],
            "new_set_name": ["NEW_SET"],
            "new_set_element_type": ["IP"],
            "action": ["create_instance_refset"],
        }
        params = {k: v[0] for k, v in form.items()}
        config, tab, message, preview = handle_post_action(form, params, config_path)
        self.assertEqual(tab, "tum-referans-setleri")
        self.assertEqual(message, "NEW_SET oluşturuldu")
        self.assertEqual(params["set"], "NEW_SET")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_handle_post_action_delete_set_bounces_back_to_the_list(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        config_path = self.temp_dir / "config.json"
        save_config(default_config(), config_path)
        form = {
            "tab": ["tum-referans-setleri"],
            "instance": ["lab1"],
            "set": ["SET_A"],
            "action": ["delete_instance_refset"],
        }
        params = {k: v[0] for k, v in form.items()}
        config, tab, message, preview = handle_post_action(form, params, config_path)
        self.assertEqual(message, "SET_A silindi")
        self.assertEqual(params["set"], "")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_handle_post_action_unknown_instance_reports_a_clear_message(self, mock_urlopen) -> None:
        config_path = self.temp_dir / "config.json"
        save_config(default_config(), config_path)
        form = {
            "tab": ["tum-referans-setleri"],
            "instance": ["does-not-exist"],
            "set": ["SET_A"],
            "action": ["delete_instance_refset"],
        }
        params = {k: v[0] for k, v in form.items()}
        config, tab, message, preview = handle_post_action(form, params, config_path)
        self.assertIn("QRadar hedefi bulunamadı", message)
        mock_urlopen.assert_not_called()


class KuralKarsilastirmaTests(unittest.TestCase):
    """Cross-instance CRE rule comparison tab -- the render layer on top of
    comparison.py's already-separately-tested grouping logic (see
    test_cre_comparison.py). These tests exercise the tab's own concerns:
    empty state, the never-collected/disabled instance distinction, and
    dispatch of the MITRE lazy-fragment sub-route."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_kural_karsilastirma_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _add_instance(
        self, name: str, with_token: bool = False, enabled: bool = True, last_collected_at=None, last_error=None
    ) -> int:
        with default_session_factory()() as session:
            instance = add_or_update_instance(session, name=name, base_url=f"https://{name}", enabled=enabled)
            if with_token:
                set_instance_token(session, instance, f"fake-token-{name}")
            session.commit()
            session.refresh(instance)
            if last_collected_at is not None or last_error is not None:
                instance.last_collected_at = last_collected_at
                instance.last_error = last_error
                session.commit()
            return instance.id

    def _add_snapshot(
        self, instance_id: int, rule_id: str, name: str, identifier: str | None, enabled: bool = True, origin: str = "SYSTEM"
    ) -> None:
        with default_session_factory()() as session:
            session.add(
                RuleSnapshot(
                    instance_id=instance_id,
                    rule_id=rule_id,
                    rule_name=name,
                    rule_type="EVENT",
                    enabled=enabled,
                    owner="admin",
                    origin=origin,
                    identifier=identifier,
                    content_hash=f"h-{instance_id}-{rule_id}",
                    raw_response={},
                )
            )
            session.commit()

    def test_render_liste_with_no_instances_shows_empty_state(self) -> None:
        rendered = render_kural_karsilastirma_liste({})
        self.assertIn("Henüz QRadar hedefi eklenmedi", rendered)

    def test_render_liste_shows_instance_status_strip(self) -> None:
        self._add_instance("lab1")
        rendered = render_kural_karsilastirma_liste({})
        self.assertIn("lab1", rendered)
        self.assertIn("Hiç toplanmadı", rendered)

    def test_render_liste_shows_error_badge_for_instance_with_last_error(self) -> None:
        import datetime as dt

        self._add_instance(
            "lab1", last_collected_at=dt.datetime.now(dt.timezone.utc), last_error="401 Unauthorized"
        )
        rendered = render_kural_karsilastirma_liste({})
        self.assertIn("401 Unauthorized", rendered)

    def test_render_liste_never_collected_and_disabled_headers_are_distinct(self) -> None:
        self._add_instance("lab1")  # never collected
        self._add_instance("lab2", enabled=False)  # disabled
        rendered = render_kural_karsilastirma_liste({})
        self.assertIn("hiç toplanmadı", rendered)
        self.assertIn("devre dışı", rendered)

    def test_render_liste_merges_shared_identifier_and_keeps_instance_only_rule_separate(self) -> None:
        lab1_id = self._add_instance("lab1")
        lab2_id = self._add_instance("lab2")
        self._add_snapshot(lab1_id, "10", "Shared Rule", "id-shared")
        self._add_snapshot(lab2_id, "77", "Shared Rule", "id-shared")
        self._add_snapshot(lab1_id, "11", "Lab1 Only Rule", "id-lab1-only")

        rendered = render_kural_karsilastirma_liste({})

        self.assertIn("lab1", rendered)
        self.assertIn("lab2", rendered)
        self.assertIn("Shared Rule", rendered)
        self.assertIn("Lab1 Only Rule", rendered)
        self.assertIn('data-rule-id="10"', rendered)
        self.assertIn('data-rule-id="77"', rendered)
        # The shared rule is ONE row (one identifier caption), not two.
        self.assertEqual(rendered.count("id-shared"), 1)
        # Lab1-only rule's lab2 cell is a plain muted dash.
        self.assertIn('<td class="text-muted">—</td>', rendered)

    def test_search_filters_rows_by_rule_name(self) -> None:
        lab1_id = self._add_instance("lab1")
        self._add_snapshot(lab1_id, "10", "Excessive Failed Logins", "id-1")
        self._add_snapshot(lab1_id, "11", "Port Scan Detected", "id-2")

        rendered = render_kural_karsilastirma_liste({"q": "Failed Logins"})

        self.assertIn("Excessive Failed Logins", rendered)
        self.assertNotIn("Port Scan Detected", rendered)

    def test_tab_dispatch_routes_to_list_by_default(self) -> None:
        rendered = render_kural_karsilastirma_tab(default_config(), {})
        self.assertIn("Kural Karşılaştırma", rendered)

    @patch("qradar_cti_sync.web.UseCaseManagerClient")
    def test_tab_dispatch_routes_fragment_params_to_mitre_slot(self, mock_client_cls) -> None:
        self._add_instance("lab1", with_token=True)
        mock_client_cls.return_value.get_rule_mapping.return_value = {"tactics": ["TA0001"]}

        rendered = render_kural_karsilastirma_tab(
            default_config(), {"fragment": "1", "mitre_instance": "lab1", "mitre_rule_id": "10"}
        )

        self.assertIn("MITRE eşlemesi var", rendered)
        # A fragment response is the bare slot content, not the full page.
        self.assertNotIn("Kural Karşılaştırma", rendered)

    def test_render_mitre_slot_unknown_instance_shows_dash(self) -> None:
        rendered = render_mitre_slot("does-not-exist", "10")
        self.assertIn("—", rendered)

    def test_render_mitre_slot_missing_token_shows_dash(self) -> None:
        self._add_instance("lab1", with_token=False)
        rendered = render_mitre_slot("lab1", "10")
        self.assertIn("—", rendered)

    @patch("qradar_cti_sync.web.UseCaseManagerClient")
    def test_render_mitre_slot_shows_badge_when_mapping_found(self, mock_client_cls) -> None:
        self._add_instance("lab1", with_token=True)
        mock_client_cls.return_value.get_rule_mapping.return_value = {"tactics": ["TA0001"]}
        rendered = render_mitre_slot("lab1", "10")
        self.assertIn("MITRE eşlemesi var", rendered)

    @patch("qradar_cti_sync.web.UseCaseManagerClient")
    def test_render_mitre_slot_shows_no_data_when_mapping_absent(self, mock_client_cls) -> None:
        self._add_instance("lab1", with_token=True)
        mock_client_cls.return_value.get_rule_mapping.return_value = None
        rendered = render_mitre_slot("lab1", "10")
        self.assertIn("Eşleme yok", rendered)


class CreCollectNowTests(unittest.TestCase):
    """The "Şimdi Topla" trigger -- collect_now_cre()'s own summarization
    plus the in-flight guard (_CRE_COLLECT_LOCK). collect_all() itself is
    always mocked here; its real behavior (per-instance error isolation,
    concurrent collection across instances) is already covered by
    test_cre_collector.py."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_cre_collect_now_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        # Belt-and-suspenders: a failure inside a test that manipulates this
        # module-level lock shouldn't be able to deadlock every later test
        # that exercises the same action.
        if _CRE_COLLECT_LOCK.locked():
            _CRE_COLLECT_LOCK.release()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_summarize_results_reports_changes_and_errors(self) -> None:
        results = [
            InstanceCollectionResult(
                instance_name="lab1",
                rules=SectionResult(fetched=5, changed=2),
                building_blocks=SectionResult(fetched=1, changed=0),
                reference_sets=SectionResult(fetched=3, changed=1),
            ),
            InstanceCollectionResult(instance_name="lab2", error="Environment variable not set"),
        ]

        message = _summarize_cre_collect_results(results)

        self.assertIn("lab1: 3 değişiklik", message)
        self.assertIn("lab2: hata (Environment variable not set)", message)

    def test_summarize_results_empty_reports_no_active_targets(self) -> None:
        self.assertEqual(_summarize_cre_collect_results([]), "Etkin QRadar hedefi yok")

    @patch("qradar_cti_sync.web.collect_all")
    def test_collect_now_cre_calls_collect_all_and_releases_lock(self, mock_collect_all) -> None:
        mock_collect_all.return_value = []

        message = collect_now_cre()

        self.assertEqual(message, "Etkin QRadar hedefi yok")
        mock_collect_all.assert_called_once()
        self.assertFalse(_CRE_COLLECT_LOCK.locked())

    @patch("qradar_cti_sync.web.collect_all")
    def test_collect_now_cre_rejects_concurrent_submission(self, mock_collect_all) -> None:
        _CRE_COLLECT_LOCK.acquire()
        try:
            message = collect_now_cre()
        finally:
            _CRE_COLLECT_LOCK.release()

        self.assertEqual(message, "Toplama zaten sürüyor, lütfen bekleyin")
        mock_collect_all.assert_not_called()

    @patch("qradar_cti_sync.web.collect_all")
    def test_collect_now_cre_releases_lock_even_if_collect_all_raises(self, mock_collect_all) -> None:
        mock_collect_all.side_effect = RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            collect_now_cre()

        self.assertFalse(_CRE_COLLECT_LOCK.locked())

    @patch("qradar_cti_sync.web.collect_all")
    def test_handle_post_action_cre_collect_now_lands_on_kural_karsilastirma_tab(self, mock_collect_all) -> None:
        mock_collect_all.return_value = []
        config_path = self.temp_dir / "config.json"
        save_config(default_config(), config_path)
        form = {"tab": ["kural-karsilastirma"], "action": ["cre_collect_now"]}
        params = {k: v[0] for k, v in form.items()}

        config, tab, message, preview = handle_post_action(form, params, config_path)

        self.assertEqual(tab, "kural-karsilastirma")
        self.assertEqual(message, "Etkin QRadar hedefi yok")


class StoredAdminCredentialTests(unittest.TestCase):
    """The DB-stored admin credential fallback (credentials.py) -- only
    ever consulted when QRADAR_CTI_SYNC_UI_PASSWORD is unset. Covers
    auth_required()/verify_credentials()'s env-wins-when-set precedence,
    the Gelişmiş panel's three render states (nothing configured / DB
    credential active / env-var controlled), and set_admin_credential_from_
    form's validation (current-password check on change, mismatched
    confirmation, minimum length, empty fields)."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_admin_cred_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        self._original_username = os.environ.get("QRADAR_CTI_SYNC_UI_USERNAME")
        self._original_password = os.environ.get("QRADAR_CTI_SYNC_UI_PASSWORD")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")
        os.environ.pop("QRADAR_CTI_SYNC_UI_USERNAME", None)
        os.environ.pop("QRADAR_CTI_SYNC_UI_PASSWORD", None)

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        if self._original_username is None:
            os.environ.pop("QRADAR_CTI_SYNC_UI_USERNAME", None)
        else:
            os.environ["QRADAR_CTI_SYNC_UI_USERNAME"] = self._original_username
        if self._original_password is None:
            os.environ.pop("QRADAR_CTI_SYNC_UI_PASSWORD", None)
        else:
            os.environ["QRADAR_CTI_SYNC_UI_PASSWORD"] = self._original_password
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # -- auth_required() / verify_credentials() --------------------------

    def test_auth_not_required_when_nothing_is_configured(self) -> None:
        self.assertFalse(auth_required())

    def test_auth_required_once_a_db_credential_is_set(self) -> None:
        with default_session_factory()() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        self.assertTrue(auth_required())

    def test_verify_credentials_against_db_stored_credential(self) -> None:
        with default_session_factory()() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        self.assertTrue(verify_credentials("admin", "s3cr3t-passw0rd"))
        self.assertFalse(verify_credentials("admin", "wrong-password"))
        self.assertFalse(verify_credentials("someone-else", "s3cr3t-passw0rd"))

    def test_env_var_wins_over_db_stored_credential_even_when_both_exist(self) -> None:
        with default_session_factory()() as session:
            set_stored_credential(session, "db-admin", "db-password")
        os.environ["QRADAR_CTI_SYNC_UI_USERNAME"] = "env-admin"
        os.environ["QRADAR_CTI_SYNC_UI_PASSWORD"] = "env-password"

        self.assertTrue(verify_credentials("env-admin", "env-password"))
        # The DB-stored credential must NOT still work once an env var is
        # set -- env wins outright, it doesn't merge/fall through.
        self.assertFalse(verify_credentials("db-admin", "db-password"))

    # -- render_admin_giris_paneli() --------------------------------------

    def test_panel_shows_setup_form_when_nothing_configured(self) -> None:
        rendered = render_admin_giris_paneli()

        self.assertIn("Kapalı", rendered)
        self.assertIn("name=\"new_admin_username\"", rendered)
        self.assertNotIn("current_admin_password", rendered)

    def test_panel_shows_change_form_with_current_password_field_once_credential_exists(self) -> None:
        with default_session_factory()() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        rendered = render_admin_giris_paneli()

        self.assertIn("admin", rendered)
        self.assertIn("current_admin_password", rendered)

    def test_panel_shows_env_controlled_note_and_hides_form_when_env_var_set(self) -> None:
        os.environ["QRADAR_CTI_SYNC_UI_USERNAME"] = "env-admin"
        os.environ["QRADAR_CTI_SYNC_UI_PASSWORD"] = "env-password"

        rendered = render_admin_giris_paneli()

        self.assertIn("ortam değişkeni", rendered)
        self.assertNotIn("name=\"new_admin_username\"", rendered)

    # -- set_admin_credential_from_form() ---------------------------------

    def test_first_time_set_needs_no_current_password(self) -> None:
        form = {
            "new_admin_username": ["admin"],
            "new_admin_password": ["s3cr3t-passw0rd"],
            "new_admin_password_confirm": ["s3cr3t-passw0rd"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Yönetici girişi güncellendi")
        self.assertTrue(verify_credentials("admin", "s3cr3t-passw0rd"))

    def test_change_succeeds_with_correct_current_password(self) -> None:
        with default_session_factory()() as session:
            set_stored_credential(session, "admin", "old-password")
        form = {
            "current_admin_password": ["old-password"],
            "new_admin_username": ["admin"],
            "new_admin_password": ["new-password-123"],
            "new_admin_password_confirm": ["new-password-123"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Yönetici girişi güncellendi")
        self.assertTrue(verify_credentials("admin", "new-password-123"))
        self.assertFalse(verify_credentials("admin", "old-password"))

    def test_change_rejected_with_wrong_current_password(self) -> None:
        with default_session_factory()() as session:
            set_stored_credential(session, "admin", "old-password")
        form = {
            "current_admin_password": ["totally-wrong"],
            "new_admin_username": ["admin"],
            "new_admin_password": ["new-password-123"],
            "new_admin_password_confirm": ["new-password-123"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Mevcut şifre yanlış")
        self.assertTrue(verify_credentials("admin", "old-password"))

    def test_rejects_mismatched_confirmation(self) -> None:
        form = {
            "new_admin_username": ["admin"],
            "new_admin_password": ["s3cr3t-passw0rd"],
            "new_admin_password_confirm": ["different-password"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Yeni şifreler eşleşmiyor")
        self.assertFalse(auth_required())

    def test_rejects_password_shorter_than_eight_characters(self) -> None:
        form = {
            "new_admin_username": ["admin"],
            "new_admin_password": ["short"],
            "new_admin_password_confirm": ["short"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Şifre en az 8 karakter olmalı")
        self.assertFalse(auth_required())

    def test_rejects_empty_username_or_password(self) -> None:
        form = {
            "new_admin_username": [""],
            "new_admin_password": ["s3cr3t-passw0rd"],
            "new_admin_password_confirm": ["s3cr3t-passw0rd"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Kullanıcı adı ve şifre boş olamaz")

    def test_blocked_when_env_var_controls_auth(self) -> None:
        os.environ["QRADAR_CTI_SYNC_UI_USERNAME"] = "env-admin"
        os.environ["QRADAR_CTI_SYNC_UI_PASSWORD"] = "env-password"
        form = {
            "new_admin_username": ["admin"],
            "new_admin_password": ["s3cr3t-passw0rd"],
            "new_admin_password_confirm": ["s3cr3t-passw0rd"],
        }

        message = set_admin_credential_from_form(form)

        self.assertEqual(message, "Yönetici girişi ortam değişkeniyle kontrol ediliyor, buradan değiştirilemez")
        with default_session_factory()() as session:
            self.assertIsNone(get_stored_credential(session))

    def test_handle_post_action_lands_on_gelismis_tab(self) -> None:
        config_path = self.temp_dir / "config.json"
        save_config(default_config(), config_path)
        form = {
            "tab": ["gelismis"],
            "action": ["set_admin_credential"],
            "new_admin_username": ["admin"],
            "new_admin_password": ["s3cr3t-passw0rd"],
            "new_admin_password_confirm": ["s3cr3t-passw0rd"],
        }
        params = {k: v[0] for k, v in form.items()}

        config, tab, message, preview = handle_post_action(form, params, config_path)

        self.assertEqual(tab, "gelismis")
        self.assertEqual(message, "Yönetici girişi güncellendi")


class InstanceTokenFormTests(unittest.TestCase):
    """The QRadar instance form's masked "Token" field (save_instances_
    from_form / render_hedef_satiri) -- typing a token directly instead of
    managing an environment variable per instance. QRADAR_CTI_SYNC_DB_PATH
    is set here for the same reason as InstanceTokenEncryptionTests in
    test_instance_registry.py: secrets.py's key file is derived from that
    env var, not from whatever path a caller passes to
    default_session_factory directly."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_instance_token_form_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_submitting_a_token_encrypts_and_stores_it(self) -> None:
        form = {
            "target_count": ["1"],
            "target_name_0": ["lab1"],
            "target_base_url_0": ["https://qradar-lab.local"],
            "target_token_env_0": [""],
            "target_token_0": ["s3cr3t-qradar-token"],
            "target_api_version_0": ["16.0"],
        }

        save_instances_from_form(form)

        with default_session_factory()() as session:
            instance = get_instance_by_name(session, "lab1")
            self.assertIsNotNone(instance.encrypted_token)
            self.assertEqual(resolve_token(instance), "s3cr3t-qradar-token")

    def test_leaving_the_token_field_blank_preserves_the_existing_token(self) -> None:
        with default_session_factory()() as session:
            instance = add_or_update_instance(
                session, name="lab1", base_url="https://qradar-lab.local"
            )
            set_instance_token(session, instance, "original-token")
            session.commit()

        form = {
            "target_count": ["1"],
            "target_name_0": ["lab1"],
            "target_base_url_0": ["https://qradar-lab.local"],
            "target_token_env_0": ["T"],
            "target_token_0": [""],
            "target_api_version_0": ["16.0"],
        }

        save_instances_from_form(form)

        with default_session_factory()() as session:
            instance = get_instance_by_name(session, "lab1")
            self.assertEqual(resolve_token(instance), "original-token")

    def test_submitting_a_new_token_overwrites_the_old_one(self) -> None:
        with default_session_factory()() as session:
            instance = add_or_update_instance(
                session, name="lab1", base_url="https://qradar-lab.local"
            )
            set_instance_token(session, instance, "old-token")
            session.commit()

        form = {
            "target_count": ["1"],
            "target_name_0": ["lab1"],
            "target_base_url_0": ["https://qradar-lab.local"],
            "target_token_env_0": ["T"],
            "target_token_0": ["new-token"],
            "target_api_version_0": ["16.0"],
        }

        save_instances_from_form(form)

        with default_session_factory()() as session:
            instance = get_instance_by_name(session, "lab1")
            self.assertEqual(resolve_token(instance), "new-token")

    def test_render_hedef_satiri_never_echoes_the_stored_token(self) -> None:
        with default_session_factory()() as session:
            instance = add_or_update_instance(
                session, name="lab1", base_url="https://qradar-lab.local"
            )
            set_instance_token(session, instance, "s3cr3t-qradar-token")
            session.commit()
            instance = get_instance_by_name(session, "lab1")

        rendered = render_hedef_satiri(instance, 0)

        self.assertNotIn("s3cr3t-qradar-token", rendered)
        self.assertIn('type="password"', rendered)

    def test_render_hedef_satiri_placeholder_reflects_whether_a_token_is_set(self) -> None:
        with default_session_factory()() as session:
            no_token_instance = add_or_update_instance(
                session, name="lab1", base_url="https://qradar-lab.local"
            )
            session.commit()
            no_token_instance = get_instance_by_name(session, "lab1")

        rendered_without = render_hedef_satiri(no_token_instance, 0)
        self.assertIn("QRadar API tokenini", rendered_without)

        with default_session_factory()() as session:
            instance = get_instance_by_name(session, "lab1")
            set_instance_token(session, instance, "s3cr3t-qradar-token")
            session.commit()
            instance = get_instance_by_name(session, "lab1")

        rendered_with = render_hedef_satiri(instance, 0)
        self.assertIn("değiştirmek için yeni token gir", rendered_with)

    def test_readiness_badge_is_ready_once_a_token_is_encrypted(self) -> None:
        with default_session_factory()() as session:
            instance = add_or_update_instance(session, name="lab1", base_url="https://qradar-lab.local")
            set_instance_token(session, instance, "s3cr3t-qradar-token")
            session.commit()
            instance = get_instance_by_name(session, "lab1")

        rendered = render_hedef_satiri(instance, 0)

        self.assertIn("Hazır", rendered)
        self.assertNotIn("Token ayarlanmadı", rendered)


if __name__ == "__main__":
    unittest.main()
