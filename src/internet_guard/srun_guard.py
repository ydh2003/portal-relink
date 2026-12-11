"""Bind the wired SRun portal to this machine and run the existing guard."""
import asyncio
import getpass
import hashlib
import json
import re
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from .clash import ClashClient
from .config import ConfigStore, atomic_write, shared_settings
from .guard import Guard
from .models import GuardStatus, LABELS, REASONS, ProbeKind, ProbeResult
from .network import BoundWiredNetwork, WindowsNetwork
from .probes import Connectivity
from .recovery import JournalStore, ProxyCoordinator
from .security import CredentialVault, credential_error_code, protect_directory, setup_logging
from .srun import SessionStatus, SrunAuthenticator, _parse_entry, _route_adapter, inspect_session, portal_config
from .system_proxy import WinInetProxy


BINDING_FILENAME = "srun-binding.json"
QINGSHUIHE_ENTRY = "http://10.253.0.237/srun_portal_pc?ac_id=1&theme=pro"


@dataclass(frozen=True)
class SrunBinding:
    entry: str
    adapter_guid: str
    gateway_fingerprint: str
    enabled: bool = False
    selected: bool = False

    def validate(self):
        _parse_entry(self.entry)
        if (type(self.enabled) is not bool or type(self.selected) is not bool
                or str(uuid.UUID(self.adapter_guid)) != self.adapter_guid
                or not re.fullmatch(r"[0-9a-f]{64}", self.gateway_fingerprint)):
            raise ValueError("invalid_wired_binding")

    @classmethod
    def load(cls, directory):
        binding = cls(**json.loads((directory / BINDING_FILENAME).read_text(encoding="utf-8")))
        binding.validate()
        return binding

    def save(self, directory):
        self.validate()
        atomic_write(directory / BINDING_FILENAME, json.dumps(asdict(self), indent=2).encode("utf-8"))

    def credential_vault(self):
        return srun_vault(self.entry)

    def config(self, enabled=True, settings=None):
        cfg = portal_config(self.entry)
        cfg.interface_guid = self.adapter_guid
        cfg.interface_alias = ""
        cfg.enabled = enabled
        cfg.page_verified = cfg.probes_verified = True
        cfg.gateway_fingerprint = self.gateway_fingerprint
        cfg.authentication = "srun"
        for key, value in (shared_settings(settings) if settings else {"allow_proxy_adjustment": False}).items():
            setattr(cfg, key, value)
        return cfg

    def guard_components(self, native, profile, *, enabled=True, settings=None):
        config = self.config(enabled, settings)
        host, _ = _parse_entry(self.entry)
        network = BoundWiredNetwork(host, native)
        return (config, network, SrunConnectivity(config), SrunAuthenticator(config, profile, network))


def srun_vault(entry):
    key = hashlib.sha256(entry.encode()).hexdigest()
    return CredentialVault(target=f"InternetGuard/srun/{key}")


class SrunConnectivity(Connectivity):
    async def discover_entry(self, snapshot, portal_url=""):
        if (self.config.target(snapshot) and snapshot.connected and snapshot.ipv4 and snapshot.gateway
                and snapshot.index and snapshot.route_index == snapshot.index):
            # The configured SRun landing page establishes a new browser flow.
            # Finding its exact login controls is required before reading credentials.
            return ProbeResult(ProbeKind.CAPTIVE, "bound_srun_entry", self.config.entry_url)
        return ProbeResult(ProbeKind.FAILURE, "network_identity_not_confirmed")


def current_binding(entry, native):
    host, _ = _parse_entry(entry)
    adapter = _route_adapter(native, host)
    if adapter is None:
        raise ValueError("wired_route_not_confirmed")
    fingerprint = native.gateway_fingerprint(adapter.index, adapter.gateway)
    if not fingerprint:
        raise ValueError("wired_gateway_not_confirmed")
    binding = SrunBinding(entry, adapter.guid, fingerprint)
    binding.validate()
    return binding


def configure(directory, entry):
    if not sys.stdin.isatty():
        print("请在本机交互式终端运行设置。")
        return 1
    native = WindowsNetwork()
    try:
        bound = current_binding(entry, native)
    except ValueError:
        print("有线绑定失败，请确认网线已连接、门户经该网卡访问且网关可达。")
        return 1
    status = asyncio.run(inspect_session(entry, native))
    if status not in (SessionStatus.LOGIN_REQUIRED, SessionStatus.AUTHENTICATED):
        print(f"未能识别校园网门户，设置已停止（{status}）。")
        return 1
    print("设置有线校园网守护。请使用校园网登录账号。")
    username = input("校园网账号：")
    password = getpass.getpass("校园网密码：")
    try:
        unchanged = current_binding(entry, native) == bound
    except ValueError:
        unchanged = False
    if not unchanged:
        print("设置期间有线网络发生变化，请回到校园网后重试。")
        return 1
    protect_directory(directory)
    try:
        bound.credential_vault().set(username, password)
    except Exception as exc:
        print(f"凭据保存失败（{credential_error_code(exc)}）。")
        return 1
    bound.save(directory)
    print("已绑定有线网卡和网关，校园网凭据已保存到 Windows 凭据管理器。")
    return 0


def _show_status(status: GuardStatus):
    detail = REASONS.get(status.reason, status.reason)
    print(f"{LABELS[status.state]}  {detail}".rstrip(), flush=True)


def watch(directory):
    try:
        binding = SrunBinding.load(directory)
    except (ValueError, TypeError, OSError, AttributeError):
        print("有线绑定尚未完成或配置无效，请先运行有线设置。")
        return 1
    vault = binding.credential_vault()
    protect_directory(directory)
    setup_logging(directory / "logs")
    try:
        store = ConfigStore(directory)
        settings = store.load() if store.path.exists() else None
    except (ValueError, TypeError, OSError):
        settings = None
    clash_path = settings.clash_config_path if settings else ""
    coordinator = ProxyCoordinator(WinInetProxy(), ClashClient(clash_path),
                                   JournalStore(directory / "proxy-recovery.dpapi"))
    print("有线校园网守护已启动。按 Ctrl+C 停止。", flush=True)
    try:
        with TemporaryDirectory(prefix="portal-relink-wired-") as profile:
            components = binding.guard_components(WindowsNetwork(), Path(profile), settings=settings)
            guard = Guard(*components, coordinator, vault, _show_status)
            asyncio.run(guard.run())
    except KeyboardInterrupt:
        print("有线守护已停止。")
    return 0
