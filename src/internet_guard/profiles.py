"""Desktop network bindings, authentication profiles and their on-disk migration."""
import hashlib
import json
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

    def ready(self, access):
        return bool(self.guid and (self.ssid if access == "wifi" else self.gateway_fingerprint))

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
    return {"srun": srun, "telecom": telecom, "custom": Config()}


@dataclass(frozen=True)
class Profiles:
    access: str = "wifi"
    authentication: str = "custom"
    bindings: dict = field(default_factory=lambda: {key: NetworkBinding() for key in ACCESS_LABELS})
    configs: dict = field(default_factory=default_profiles)

    @property
    def binding(self):
        return self.bindings[self.access]

    @property
    def config(self):
        config = self.binding.apply(self.configs[self.authentication])
        if not self.binding.ready(self.access):
            config.enabled = False
        return replace(config, **shared_settings(self.configs["custom"]))

    def select(self, *, access=None, authentication=None):
        configs = {key: replace(cfg, enabled=False) for key, cfg in self.configs.items()}
        return replace(self, access=access or self.access, authentication=authentication or self.authentication,
                       configs=configs)

    def with_binding(self, binding):
        return replace(self, bindings={**self.bindings, self.access: binding})

    def with_config(self, config):
        return replace(self, configs={**self.configs, self.authentication: config})

    def with_settings(self, **settings):
        return replace(self, configs={key: replace(cfg, **settings) for key, cfg in self.configs.items()})


class ProfileStore(ConfigStore):
    def load_profiles(self):
        profiles = Profiles()
        raw = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else None
        if raw is not None:
            desktop = raw.pop("desktop", None)
            custom = decode_config(raw)
            if custom.authentication != "custom":
                raise ValueError("invalid_saved_configuration")
            profiles.configs["custom"] = custom
            if desktop is not None:
                access, auth = desktop["access"], desktop["authentication"]
                if access not in ACCESS_LABELS or auth not in AUTH_LABELS:
                    raise ValueError("invalid_saved_configuration")
                bindings = {key: NetworkBinding(**desktop["bindings"][key]) for key in ACCESS_LABELS}
                for key in ("srun", "telecom"):
                    cfg = decode_config(desktop[key])
                    if cfg.authentication != key:
                        raise ValueError("invalid_saved_configuration")
                    profiles.configs[key] = cfg
                if any(cfg.enabled for key, cfg in profiles.configs.items() if key != auth):
                    raise ValueError("invalid_saved_configuration")
                return replace(profiles, access=access, authentication=auth, bindings=bindings)
            profiles.bindings["wifi"] = NetworkBinding(custom.interface_guid, custom.interface_alias, custom.ssid)
        else:
            custom = profiles.configs["custom"]
        try:
            legacy = SrunBinding.load(self.directory)
        except (FileNotFoundError, ValueError, TypeError, OSError, AttributeError):
            return profiles
        prefer_wired = legacy.enabled or (not custom.enabled and (legacy.selected or raw is None))
        profiles.bindings["wired"] = NetworkBinding(legacy.adapter_guid, "", "", legacy.gateway_fingerprint)
        profiles.configs["srun"] = legacy.config(enabled=bool(prefer_wired and legacy.enabled))
        if prefer_wired:
            profiles.configs["custom"] = replace(custom, enabled=False)
            if raw is None:
                profiles = profiles.with_settings(allow_proxy_adjustment=False)
            return replace(profiles, access="wired", authentication="srun")
        return profiles

    def save_profiles(self, profiles):
        raw = encode_config(profiles.configs["custom"])
        raw["desktop"] = {"access": profiles.access, "authentication": profiles.authentication,
                          "bindings": {key: asdict(binding) for key, binding in profiles.bindings.items()},
                          **{key: encode_config(profiles.configs[key]) for key in ("srun", "telecom")}}
        atomic_write(self.path, json.dumps(raw, ensure_ascii=False, indent=2).encode("utf-8"))


def profile_network(access, config, native):
    return BoundWiredNetwork(urlsplit(config.portal_origin).hostname, native) if access == "wired" else native


def profile_components(access, config, native, directory):
    network = profile_network(access, config, native)
    path = directory / {"srun": "wired-browser-profile", "custom": "browser-profile",
                        "telecom": "telecom-browser-profile"}[config.authentication]
    if config.authentication == "srun":
        return network, SrunConnectivity(config), SrunAuthenticator(config, path, network)
    return network, Connectivity(config), BrowserAuthenticator(config, path)


def profile_vault(config):
    if config.authentication == "srun":
        return srun_vault(config.entry_url)
    target = "InternetGuard/telecom" if config.authentication == "telecom" else CredentialVault.target
    if config.portal_origin not in (config.legacy_vault_origin, Config.portal_origin):
        target += "/" + hashlib.sha256(config.portal_origin.encode()).hexdigest()
    return CredentialVault(target=target)
