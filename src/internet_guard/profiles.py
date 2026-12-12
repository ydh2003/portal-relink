"""Desktop network bindings, authentication profiles and their on-disk migration."""
import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field, replace
from urllib.parse import urlsplit

from .auth import BrowserAuthenticator
from .config import Config, ConfigStore, atomic_write, decode_config, encode_config, shared_settings
from .network import BoundWiredNetwork
from .probes import Connectivity
from .security import CredentialVault
from .srun import SrunAuthenticator, portal_config
from .srun_guard import QINGSHUIHE_ENTRY, SrunBinding, SrunConnectivity, srun_vault


ACCESS_LABELS = {"wired": "网线直连（有线）", "wifi": "无线网络（Wi-Fi）"}
AUTH_LABELS = {"srun": "清水河校园网", "telecom": "电信网", "custom": "自定义门户"}


@dataclass(frozen=True)
class NetworkBinding:
    guid: str = ""
    alias: str = ""
    ssid: str = ""
    gateway_fingerprint: str = ""

    def __post_init__(self):
        if not all(isinstance(value, str) for value in (self.guid, self.alias, self.ssid, self.gateway_fingerprint)):
            raise ValueError("invalid_network_binding")

    def ready(self, access):
        if access == "wifi":
            return bool(self.guid and self.ssid and not self.gateway_fingerprint)
        return bool(access == "wired" and self.guid and self.gateway_fingerprint and not self.ssid)

    @property
    def key(self):
        # DHCP leases and adapter display names can change without changing networks.
        return self.guid.lower(), self.ssid, self.gateway_fingerprint

    @property
    def title(self):
        if self.ssid:
            return f"Wi-Fi · {self.ssid}"
        return f"有线 · {self.alias or '以太网'}"

    @property
    def detail(self):
        return self.alias if self.ssid else f"网关标识 {self.gateway_fingerprint[:6]}"

    @classmethod
    def from_config(cls, cfg):
        return cls(cfg.interface_guid, cfg.interface_alias, cfg.ssid, cfg.gateway_fingerprint)

    def apply(self, cfg):
        bound = replace(cfg, interface_guid=self.guid, interface_alias=self.alias, ssid=self.ssid,
                        gateway_fingerprint=self.gateway_fingerprint)
        if bound.signature(page=True) != cfg.signature(page=True):
            bound.page_verified = bound.enabled = False
            bound.precheck_signature = ""
        if bound.signature() != cfg.signature():
            bound.probes_verified = bound.enabled = False
        return bound


def default_profiles():
    srun = portal_config(QINGSHUIHE_ENTRY)
    srun.authentication = "srun"
    telecom = Config(authentication="telecom",
                     username_selector='input[name="username"], input[name="account"], input#username',
                     password_selector='input[type="password"]',
                     submit_selector='button:text-is("立即登录"), button:text-is("电信登录"), '
                                     'input[type="submit"][value="立即登录"], input[type="submit"][value="电信登录"]')
    scope = uuid.uuid4().hex
    return {key: replace(cfg, network_scope=scope)
            for key, cfg in (("srun", srun), ("telecom", telecom), ("custom", Config()))}


@dataclass(frozen=True)
class NetworkProfile:
    access: str = "wifi"
    binding: NetworkBinding = NetworkBinding()
    authentication: str = "custom"
    configs: dict = field(default_factory=default_profiles)
    name: str = ""
    auto_signature: str = ""

    @property
    def title(self):
        return self.name or self.binding.title

    @property
    def bound(self):
        return self.binding.ready(self.access)

    def _authorization(self):
        cfg = self.binding.apply(self.configs[self.authentication])
        if not self.bound or not cfg.setup_ready or cfg.authentication != self.authentication:
            return ""
        # A deferred form check can complete without changing the user's consent.
        # Changes to the network, credential scope, portal or probes cannot.
        return hashlib.sha256((cfg.signature(page=True) + cfg.signature()).encode()).hexdigest()

    @property
    def auto_switch(self):
        return bool(self.auto_signature) and self.auto_signature == self._authorization()

    def with_auto_switch(self, enabled):
        signature = self._authorization() if enabled else ""
        if enabled and not signature:
            raise ValueError("setup_not_verified")
        return replace(self, auto_signature=signature)

    def paused(self):
        return replace(self, configs={key: replace(cfg, enabled=False) for key, cfg in self.configs.items()})

    def with_settings(self, settings):
        return replace(self, configs={key: replace(cfg, **settings) for key, cfg in self.configs.items()})


@dataclass(frozen=True)
class Profiles:
    current: NetworkProfile = field(default_factory=NetworkProfile)
    others: tuple[NetworkProfile, ...] = ()  # most recently used first; always paused

    @property
    def access(self):
        return self.current.access

    @property
    def authentication(self):
        return self.current.authentication

    @property
    def configs(self):
        return self.current.configs

    @property
    def binding(self):
        return self.current.binding

    @property
    def config(self):
        config = self.binding.apply(self.configs[self.authentication])
        if not self.current.bound:
            config.enabled = False
        return replace(config, **shared_settings(self.configs["custom"]))

    @property
    def saved(self):
        return (self.current, *self.others) if self.current.bound else self.others

    def find(self, binding):
        return next((item for item in self.saved if item.binding.key == binding.key), None)

    def _switch(self, target):
        others = tuple(item.paused() if item is self.current else item for item in self.saved
                       if item.binding.key != target.binding.key)
        return Profiles(target.paused().with_settings(shared_settings(self.configs["custom"])), others)

    def select(self, *, access=None, authentication=None):
        if access is not None and access != self.access:
            target = next((item for item in self.others if item.access == access), None)
            profiles = self._switch(target or NetworkProfile(access=access))
        else:
            profiles = replace(self, current=self.current.paused())
        if authentication is not None and authentication != profiles.authentication:
            profiles = replace(profiles, current=replace(profiles.current, authentication=authentication,
                                                          auto_signature=""))
        return profiles

    def with_binding(self, binding, *, access=None):
        access = access or self.access
        if not binding.ready(access):
            raise ValueError("invalid_network_binding")
        target = self.find(binding)
        if target:
            # Preserve the signed GUID's spelling; the adapter may have been renamed.
            target = replace(target, binding=replace(target.binding, alias=binding.alias))
        elif not self.current.bound and access == self.access:
            target = replace(self.current, binding=binding)
        else:
            target = NetworkProfile(access=access, binding=binding)
        return self._switch(target)

    def rename(self, binding, name):
        name = name.strip()
        if len(name) > 32 or (name and not name.isprintable()):
            raise ValueError("invalid_network_name")
        target = self.find(binding)
        if not target:
            raise ValueError("unknown_network")
        if name and any(item is not target and item.title.casefold() == name.casefold() for item in self.saved):
            raise ValueError("duplicate_network_name")
        if target is self.current:
            return replace(self, current=replace(target, name=name))
        return replace(self, others=tuple(replace(item, name=name) if item is target else item for item in self.others))

    def forget(self, binding):
        if self.current.bound and binding.key == self.binding.key:
            return replace(self, current=NetworkProfile(access=self.access).with_settings(shared_settings(self.config)))
        return replace(self, others=tuple(item for item in self.others if item.binding.key != binding.key))

    def with_config(self, config):
        item = replace(self.current, configs={**self.configs, self.authentication: config})
        if item.auto_signature and not item.auto_switch:
            item = item.with_auto_switch(False)
        return replace(self, current=item)

    def with_auto_switch(self, enabled):
        return replace(self, current=self.current.with_auto_switch(enabled))

    def with_settings(self, **settings):
        return replace(self, current=self.current.with_settings(settings))


def _encode_network(item):
    return {"access": item.access, "authentication": item.authentication, "binding": asdict(item.binding),
            "auto_signature": item.auto_signature if item.auto_switch else "",
            "name": item.name, **{key: encode_config(item.binding.apply(cfg)) for key, cfg in item.configs.items()}}


def _decode_network(data, *, active=False):
    binding = NetworkBinding(**data["binding"])
    access, auth = data["access"], data["authentication"]
    configs = {key: decode_config(data[key]) for key in AUTH_LABELS}
    item = NetworkProfile(access, binding, auth, configs, data["name"], data.get("auto_signature", ""))
    if (access not in ACCESS_LABELS or auth not in AUTH_LABELS or not isinstance(item.name, str)
            or not isinstance(item.auto_signature, str)
            or len(item.name) > 32 or (item.name and not item.name.isprintable())
            or not (item.bound or (active and binding == NetworkBinding()))):
        raise ValueError("invalid_saved_configuration")
    for key, cfg in configs.items():
        if (cfg.authentication != key or NetworkBinding.from_config(cfg).key != binding.key
                or (cfg.enabled and not (active and item.bound and key == auth))
                or not isinstance(cfg.network_scope, str)
                or (cfg.network_scope and uuid.UUID(cfg.network_scope).hex != cfg.network_scope)):
            raise ValueError("invalid_saved_configuration")
    return item if item.auto_switch else item.with_auto_switch(False)


def _migrate(access, auth, bindings, configs):
    # v0.1.8 kept one config per provider, even when the last binding of that
    # provider was not the currently selected network. Assign it by identity.
    # Some earlier unbound Wi-Fi defaults carried only the adapter alias "WLAN".
    bindings = {kind: binding if any(binding.key) else NetworkBinding() for kind, binding in bindings.items()}
    if any(binding != NetworkBinding() and not binding.ready(kind) for kind, binding in bindings.items()):
        raise ValueError("invalid_network_binding")
    current = NetworkProfile(access, bindings[access], auth)
    records = {current.binding.key: current}
    for kind, binding in bindings.items():
        if binding.ready(kind) and binding.key not in records:
            records[binding.key] = NetworkProfile(kind, binding)
    assigned = set()
    for key, cfg in configs.items():
        if cfg.authentication != key or (cfg.enabled and key != auth):
            raise ValueError("invalid_saved_configuration")
        binding = NetworkBinding.from_config(cfg)
        kind = "wifi" if binding.ssid else "wired"
        if binding.ready(kind):
            if binding.key not in records:
                records[binding.key] = NetworkProfile(kind, binding)
            owner = binding.key
        else:
            # An unbound preset must not inherit a provider-wide password.
            owner = current.binding.key
            cfg = replace(cfg, network_scope=current.configs[key].network_scope, enabled=False,
                          page_verified=False, probes_verified=False, precheck_signature="")
        item = records[owner]
        if owner != current.binding.key:
            cfg = replace(cfg, enabled=False)
            if owner not in assigned:
                item = replace(item, authentication=key)
        records[owner] = replace(item, configs={**item.configs, key: cfg})
        assigned.add(owner)
    active = records.pop(current.binding.key)
    return Profiles(active, tuple(records.values())).with_settings(**shared_settings(configs["custom"]))


class ProfileStore(ConfigStore):
    _before_migration = None
    _load_failed = False

    def load_profiles(self):
        # Do not overwrite a damaged or newer multi-network library with the
        # temporary defaults displayed while the recovery worker is running.
        self._load_failed = True
        profiles = self._read_profiles()
        self._load_failed = False
        return profiles

    def _read_profiles(self):
        self._before_migration = None
        original = self.path.read_bytes() if self.path.exists() else None
        raw = json.loads(original.decode("utf-8")) if original is not None else None
        if original is not None and not isinstance(raw, dict):
            raise ValueError("invalid_saved_configuration")
        if raw is not None:
            desktop = raw.pop("desktop", None)
            if desktop is not None and "version" in desktop:
                if desktop["version"] != 2:
                    raise ValueError("invalid_saved_configuration")
                active = _decode_network({**desktop, "custom": raw}, active=True)
                others = tuple(_decode_network(item) for item in desktop["others"])
                profiles = Profiles(active, others)
                if len({item.binding.key for item in profiles.saved}) != len(profiles.saved):
                    raise ValueError("invalid_saved_configuration")
                slots = [(key, cfg.network_scope) for item in (active, *others) for key, cfg in item.configs.items()]
                if len(set(slots)) != len(slots):
                    raise ValueError("invalid_saved_configuration")
                return profiles
            self._before_migration = original
            custom = decode_config(raw)
            if desktop is not None:
                access, auth = desktop["access"], desktop["authentication"]
                if access not in ACCESS_LABELS or auth not in AUTH_LABELS:
                    raise ValueError("invalid_saved_configuration")
                bindings = {key: NetworkBinding(**desktop["bindings"][key]) for key in ACCESS_LABELS}
                return _migrate(access, auth, bindings, {"custom": custom, **{
                    key: decode_config(desktop[key]) for key in ("srun", "telecom")}})
        else:
            custom = Config()
        bindings = {"wifi": NetworkBinding.from_config(custom) if custom.ssid else NetworkBinding(),
                    "wired": NetworkBinding()}
        try:
            legacy = SrunBinding.load(self.directory)
        except (FileNotFoundError, ValueError, TypeError, OSError, AttributeError):
            return _migrate("wifi", "custom", bindings, {"custom": custom})
        prefer_wired = legacy.enabled or (not custom.enabled and (legacy.selected or raw is None))
        bindings["wired"] = NetworkBinding(legacy.adapter_guid, "", "", legacy.gateway_fingerprint)
        if prefer_wired:
            custom = replace(custom, enabled=False)
            if raw is None:
                custom.allow_proxy_adjustment = False
        return _migrate("wired" if prefer_wired else "wifi", "srun" if prefer_wired else "custom", bindings,
                        {"custom": custom, "srun": legacy.config(enabled=bool(prefer_wired and legacy.enabled))})

    def save_profiles(self, profiles):
        if self._load_failed:
            raise OSError("invalid_saved_configuration")
        desktop = _encode_network(profiles.current)
        raw = desktop.pop("custom")  # Preserve ConfigStore's top-level reader for shared settings.
        raw["desktop"] = {"version": 2, **desktop, "others": [_encode_network(item) for item in profiles.others]}
        if self._before_migration is not None:
            backup = self.directory / "config.before-networks.json"
            if not backup.exists():
                atomic_write(backup, self._before_migration)
            self._before_migration = None
        atomic_write(self.path, json.dumps(raw, ensure_ascii=False, indent=2).encode("utf-8"))


def profile_network(access, config, native):
    return BoundWiredNetwork(urlsplit(config.portal_origin).hostname, native) if access == "wired" else native


def profile_components(access, config, native, directory):
    network = profile_network(access, config, native)
    path = directory / {"srun": "wired-browser-profile", "custom": "browser-profile",
                        "telecom": "telecom-browser-profile"}[config.authentication]
    if config.network_scope:
        path = directory / "network-profiles" / _site_key(config)
    if config.authentication == "srun":
        return network, SrunConnectivity(config), SrunAuthenticator(config, path, network)
    return network, Connectivity(config), BrowserAuthenticator(config, path)


def _site_key(config):
    site = config.entry_url if config.authentication == "srun" else config.portal_origin
    return hashlib.sha256(json.dumps([config.network_scope, config.authentication, site]).encode()).hexdigest()


def profile_vault(config):
    if config.network_scope:
        return CredentialVault(target="InternetGuard/network/" + _site_key(config))
    if config.authentication == "srun":
        return srun_vault(config.entry_url)
    target = "InternetGuard/telecom" if config.authentication == "telecom" else CredentialVault.target
    if config.portal_origin not in (config.legacy_vault_origin, Config.portal_origin):
        target += "/" + hashlib.sha256(config.portal_origin.encode()).hexdigest()
    return CredentialVault(target=target)
