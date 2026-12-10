import pytest
import httpx

from internet_guard.config import Config, ConfigStore
from internet_guard.models import NetworkSnapshot, ProbeBatch, ProbeKind, ProbeResult
from internet_guard.probes import Connectivity
from internet_guard.security import redact


async def resolver(_):
    return ["1.2.3.4"]


async def test_portal_200_is_not_online():
    cfg = Config()
    cfg.probes = cfg.probes[:1]
    probe = Connectivity(cfg, lambda: httpx.MockTransport(lambda r: httpx.Response(200, text="<html>登录</html>")), resolver)
    assert not (await probe.check(NetworkSnapshot())).online


async def test_expected_text_online():
    cfg = Config()
    cfg.probes = cfg.probes[:1]
    probe = Connectivity(cfg, lambda: httpx.MockTransport(lambda r: httpx.Response(200, text="Microsoft Connect Test")), resolver)
    assert (await probe.check(NetworkSnapshot())).online


async def test_trusted_redirect_captured_without_following():
    cfg = Config()
    cfg.probes = cfg.probes[:1]
    probe = Connectivity(cfg, lambda: httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": cfg.entry_url})), resolver)
    batch = await probe.check(NetworkSnapshot())
    assert batch.portal_url == cfg.entry_url
    assert not batch.online


async def test_untrusted_redirect_rejected():
    cfg = Config()
    cfg.probes = cfg.probes[:1]
    probe = Connectivity(cfg, lambda: httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": "http://evil.example/login"})), resolver)
    assert not (await probe.check(NetworkSnapshot())).portal_url


async def test_fake_ip_classified():
    async def fake(_):
        return ["198.18.1.1"]
    batch = await Connectivity(Config(), resolver=fake).check(NetworkSnapshot())
    assert all(r.kind == ProbeKind.FAKE_IP for r in batch.results)


def test_default_disabled_and_gate(tmp_path):
    store = ConfigStore(tmp_path)
    cfg = store.load()
    assert not cfg.enabled
    cfg.enabled = True
    with pytest.raises(ValueError):
        store.save(cfg)


def test_trust_rejects_userinfo_wrong_port_and_host():
    cfg = Config()
    assert not cfg.trusted("http://portal.example.evil.example/")
    assert not cfg.trusted("http://user:pass@portal.example/")
    assert not cfg.trusted("http://portal.example:8080/")
    assert cfg.trusted(cfg.entry_url)


def test_config_roundtrip(tmp_path):
    store = ConfigStore(tmp_path)
    cfg = Config(enabled=True, interface_guid="test-guid", ssid="saved-wifi", page_verified=True,
                 probes_verified=True, portal_origin="http://saved-portal.example",
                 entry_url="http://saved-portal.example/login")
    store.save(cfg)
    assert store.load() == cfg


def test_hand_edited_endpoints_invalidate_approval(tmp_path):
    import json
    store = ConfigStore(tmp_path)
    cfg = Config(enabled=True, interface_guid="test-guid", page_verified=True, probes_verified=True)
    store.save(cfg)
    raw = json.loads(store.path.read_text())
    raw["probes"][1]["url"] = "https://example.org/"
    store.path.write_text(json.dumps(raw))
    changed = store.load()
    assert not changed.enabled and not changed.probes_verified


def test_old_entry_workflow_approval_requires_recalibration(tmp_path):
    import json
    import hashlib
    cfg = Config(enabled=True, interface_guid="test-guid", page_verified=True, probes_verified=True)
    store = ConfigStore(tmp_path)
    store.save(cfg)
    old_data = [cfg.interface_guid, cfg.ssid, cfg.portal_origin, cfg.entry_url,
                cfg.username_selector, cfg.password_selector, cfg.submit_selector, cfg.auth_path]
    raw = json.loads(store.path.read_text())
    raw["page_signature"] = hashlib.sha256(json.dumps(old_data, sort_keys=True).encode()).hexdigest()
    store.path.write_text(json.dumps(raw))
    changed = store.load()
    assert not changed.page_verified and not changed.enabled
    assert changed.probes_verified


def test_redaction():
    text = redact("password=dummy secret=control http://portal.example/login?ticket=ST-test account 18100000000")
    assert "dummy" not in text and "control" not in text and "ST-test" not in text and "18100000000" not in text


def test_one_whitelisted_endpoint_cannot_hide_captive_network():
    assert not ProbeBatch((ProbeResult(ProbeKind.ONLINE), ProbeResult(ProbeKind.CAPTIVE))).online
    assert not ProbeBatch(()).online


@pytest.mark.parametrize("query", ["execution=old", "ticket=", "flowSessionId=expired", "password=x"])
def test_saved_entry_rejects_transient_fields(query):
    cfg = Config(entry_url="http://portal.example/portal/?" + query)
    with pytest.raises(ValueError):
        cfg.validate()


async def test_dns_failures_are_distinct_from_fake_ip():
    async def fail(_):
        raise OSError("dns")
    batch = await Connectivity(Config(), resolver=fail).check(NetworkSnapshot())
    assert all(r.reason == "dns_resolution_failed" for r in batch.results)


async def test_entire_probe_has_bounded_timeout():
    import asyncio
    async def slow(_):
        await asyncio.sleep(10)
    cfg = Config(probe_timeout=0.02)
    batch = await Connectivity(cfg, resolver=slow).check(NetworkSnapshot())
    assert all(r.reason == "probe_total_timeout" for r in batch.results)


def test_log_retention_uses_age_not_only_file_count(tmp_path):
    from datetime import date, timedelta
    from internet_guard.security import DailyLogHandler
    old = tmp_path / ("guard.log." + (date.today() - timedelta(days=30)).isoformat())
    recent = tmp_path / ("guard.log." + date.today().isoformat())
    unrelated = tmp_path / "guard.log.notes"
    for path in (old, recent, unrelated):
        path.touch()
    handler = DailyLogHandler(tmp_path / "guard.log", when="midnight", backupCount=7)
    try:
        assert handler.getFilesToDelete() == [str(old)]
    finally:
        handler.close()
