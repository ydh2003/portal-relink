import json
import hashlib
import os
import tempfile
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit, parse_qs


def atomic_write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".guard-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


@dataclass
class ProbeSpec:
    url: str
    status: int = 200
    body: str | None = None


@dataclass
class Config:
    schema: int = 1
    enabled: bool = False
    interface_alias: str = "WLAN"
    interface_guid: str = ""
    ssid: str = ""
    portal_origin: str = "http://portal.example"
    entry_url: str = "http://portal.example/portal/"
    page_verified: bool = False
    probes_verified: bool = False
    page_signature: str = ""
    probe_signature: str = ""
    username_selector: str = 'input[name="username"]'
    password_selector: str = 'input[name="password"]'
    submit_selector: str = 'button:has-text("立即登录"), input[type="submit"][value="立即登录"]'
    auth_path: str = "/cas-sso/login"
    interval: float = 15
    probe_timeout: float = 5
    failure_threshold: int = 3
    auth_timeout: float = 60
    verify_delay: float = 3
    allow_proxy_adjustment: bool = True
    clash_config_path: str = ""
    probes: list[ProbeSpec] = field(default_factory=lambda: [
        ProbeSpec("http://www.msftconnecttest.com/connecttest.txt", body="Microsoft Connect Test"),
        ProbeSpec("https://www.baidu.com/"),
    ])
    gateway_fingerprint: str = ""
    authentication: str = "custom"
    precheck_signature: str = ""
    legacy_vault_origin: str = ""
    network_scope: str = ""  # Empty only for pre-existing, unscoped credential slots.

    def trusted(self, url: str):
        try:
            u, origin = urlsplit(url), urlsplit(self.portal_origin)
            return (u.scheme in ("http", "https") and bool(u.hostname) and not u.username and not u.password
                    and u.hostname == origin.hostname
                    and (u.port or (443 if u.scheme == "https" else 80))
                    == (origin.port or (443 if origin.scheme == "https" else 80))
                    and u.scheme == origin.scheme)
        except ValueError:
            return False

    def target(self, snapshot):
        if not (self.interface_guid and snapshot.guid.lower() == self.interface_guid.lower()
                and snapshot.ssid == self.ssid and not snapshot.error):
            return False
        if not self.ssid and snapshot.connected and snapshot.ipv4 and snapshot.gateway:
            return bool(self.gateway_fingerprint and snapshot.gateway_fingerprint == self.gateway_fingerprint)
        return True

    def signature(self, page=False):
        data = (["fresh-network-entry-v1", self.interface_guid, self.ssid, self.portal_origin, self.entry_url,
                 self.username_selector, self.password_selector, self.submit_selector, self.auth_path] if page else
                [self.interface_guid, self.ssid, [asdict(p) for p in self.probes]])
        if self.gateway_fingerprint or self.authentication != "custom":
            data.extend([self.gateway_fingerprint, self.authentication])
        if self.network_scope:
            data.append(self.network_scope)
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()

    def check_signature(self):
        # Bind partial evidence to BOTH sets of rules, including which half was seen.
        data = ["precheck-v1", self.signature(page=True), self.signature(),
                self.page_verified, self.probes_verified]
        return hashlib.sha256(json.dumps(data).encode()).hexdigest()

    @property
    def prechecked(self):
        return bool(self.precheck_signature) and self.precheck_signature == self.check_signature()

    @property
    def setup_ready(self):
        return (self.page_verified and self.probes_verified) or self.prechecked

    def with_observation(self, *, login_form: bool):
        """Record either a trusted captive form or an online check, never a password test."""
        both_seen = self.prechecked and self.page_verified != login_form
        checked = replace(self, page_verified=login_form or (self.page_verified and self.setup_ready),
                          probes_verified=self.authentication == "srun" or self.probes_verified or both_seen,
                          precheck_signature="")
        if not checked.setup_ready:
            checked.precheck_signature = checked.check_signature()
        return checked

    def validate(self):
        if self.schema != 1 or not self.trusted(self.entry_url):
            raise ValueError("invalid_portal_configuration")
        if (not self.auth_path.startswith("/") or self.auth_path.startswith("//")
                or any(c in self.auth_path for c in ("?", "#", "\\"))):
            raise ValueError("invalid_auth_path")
        transient = {"flowsessionid", "sessionid", "execution", "ticket", "password", "croypto", "captcha_payload"}
        if any(k.lower() in transient for k in parse_qs(urlsplit(self.entry_url).query, keep_blank_values=True)):
            raise ValueError("persisted_entry_contains_transient_credentials")
        if not (5 <= self.interval <= 300 and 1 <= self.probe_timeout <= 30
                and 1 <= self.failure_threshold <= 10 and 10 <= self.auth_timeout <= 120
                and 0 <= self.verify_delay <= 30):
            raise ValueError("invalid_timing")
        if not 1 <= len(self.probes) <= 5:
            raise ValueError("invalid_probes")
        for p in self.probes:
            u = urlsplit(p.url)
            if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
                raise ValueError("invalid_probe_url")
            if u.scheme == "http" and p.body is None:
                raise ValueError("http_probe_requires_expected_body")
        if not any(urlsplit(p.url).scheme == "https" for p in self.probes):
            raise ValueError("https_probe_required")
        if self.enabled and not (self.interface_guid and self.setup_ready):
            raise ValueError("setup_not_verified")


SHARED_SETTINGS = ("interval", "failure_threshold", "auth_timeout", "allow_proxy_adjustment", "clash_config_path")


def shared_settings(config):
    return {key: getattr(config, key) for key in SHARED_SETTINGS}


def decode_config(raw):
    raw = dict(raw)
    raw["probes"] = [ProbeSpec(**p) for p in raw.get("probes", [])]
    cfg = Config(**raw)
    # Older desktop builds used a single Windows credential per provider. Keep
    # that slot only for the site configured at upgrade, never a newly typed one.
    if "legacy_vault_origin" not in raw and cfg.authentication in ("custom", "telecom"):
        cfg.legacy_vault_origin = cfg.portal_origin
    # Changes to a signed setting require a fresh check before auto-login.
    if cfg.precheck_signature and not cfg.prechecked:
        cfg.precheck_signature, cfg.enabled = "", False
    if cfg.page_verified and cfg.page_signature != cfg.signature(page=True):
        cfg.page_verified = cfg.enabled = False
    if cfg.probes_verified and cfg.probe_signature != cfg.signature():
        cfg.probes_verified = cfg.enabled = False
    cfg.validate()
    return cfg


def encode_config(cfg):
    cfg.validate()
    return dict(asdict(cfg), page_signature=cfg.signature(page=True) if cfg.page_verified else "",
                probe_signature=cfg.signature() if cfg.probes_verified else "")


class ConfigStore:
    def __init__(self, directory: Path):
        self.directory = directory
        self.path = directory / "config.json"

    def load(self):
        if not self.path.exists():
            return Config()
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        raw.pop("desktop", None)
        return decode_config(raw)

    def save(self, cfg: Config):
        raw = encode_config(cfg)
        cfg.page_signature, cfg.probe_signature = raw["page_signature"], raw["probe_signature"]
        atomic_write(self.path, json.dumps(raw, ensure_ascii=False, indent=2).encode("utf-8"))


def default_data_dir():
    return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "InternetGuard"
