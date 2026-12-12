from dataclasses import dataclass, field
from enum import StrEnum


class State(StrEnum):
    PAUSED = "paused"
    WAIT_NETWORK = "wait_network"
    WRONG_NETWORK = "wrong_network"
    CHECKING = "checking"
    ONLINE = "online"
    AUTH_REQUIRED = "auth_required"
    PROXY_ADJUSTING = "proxy_adjusting"
    AUTHENTICATING = "authenticating"
    VERIFYING = "verifying"
    BACKOFF = "backoff"
    USER_ACTION = "user_action"
    RESTORE_PENDING = "restore_pending"
    PROXY_FAULT = "proxy_fault"


LABELS = {
    State.PAUSED: "已暂停自动重连",
    State.WAIT_NETWORK: "等待网线或 Wi-Fi 就绪",
    State.WRONG_NETWORK: "未连接到已绑定的网络",
    State.CHECKING: "正在检测网络连通性",
    State.ONLINE: "网络正常",
    State.AUTH_REQUIRED: "检测到需要网页登录",
    State.PROXY_ADJUSTING: "正在临时调整代理以便登录",
    State.AUTHENTICATING: "正在自动登录",
    State.VERIFYING: "正在确认网络是否恢复",
    State.BACKOFF: "登录未成功，等待稍后重试",
    State.USER_ACTION: "需要你手动处理",
    State.RESTORE_PENDING: "待还原临时代理设置",
    State.PROXY_FAULT: "网络已通，但 Clash 代理通道异常",
}


@dataclass(frozen=True)
class NetworkSnapshot:
    guid: str = ""
    alias: str = ""
    ssid: str = ""
    connected: bool = False
    ipv4: str = ""
    gateway: str = ""
    dns: tuple[str, ...] = ()
    index: int = 0
    route_index: int = 0
    error: str = ""
    gateway_fingerprint: str = ""

    @property
    def identity(self):
        identity = self.guid, self.ssid, self.ipv4, self.gateway
        return (*identity, self.gateway_fingerprint) if self.gateway_fingerprint else identity


class ProbeKind(StrEnum):
    ONLINE = "online"
    CAPTIVE = "captive"
    FAILURE = "failure"
    FAKE_IP = "fake_ip"


@dataclass(frozen=True)
class ProbeResult:
    kind: ProbeKind
    reason: str = ""
    portal_url: str = field(default="", repr=False)


@dataclass(frozen=True)
class ProbeBatch:
    results: tuple[ProbeResult, ...]

    @property
    def online(self):
        # A whitelisted HTTP endpoint alone must not hide a captive HTTPS path.
        return bool(self.results) and all(r.kind == ProbeKind.ONLINE for r in self.results)

    @property
    def portal_url(self):
        return next((r.portal_url for r in self.results if r.kind == ProbeKind.CAPTIVE), "")


class AuthCode(StrEnum):
    READY = "ready"
    ONLINE_CHECKED = "already_online"
    SESSION_ACTIVE = "session_active"
    LOGIN_UNCONFIRMED = "login_unconfirmed"
    SUBMITTED = "submitted"
    CAPTCHA = "captcha"
    CREDENTIAL_ERROR = "credential_error"
    ACCOUNT_RESTRICTED = "account_restricted"
    PAGE_CHANGED = "page_changed"
    UNREACHABLE = "unreachable"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class FormEvidence:
    ready: bool
    code: AuthCode = AuthCode.PAGE_CHANGED
    structure: tuple[dict, ...] = field(default=(), repr=False)
    detail: str = ""  # safe reason code only; never a URL, page text or credential
    entry_source: str = ""  # safe enum only; never the dynamic entry URL


REASONS = {
    "setup_not_verified": "请到“连接与认证”绑定网络并检查连接，无需先断网。",
    "credentials_unavailable": "无法读取账号密码。请到“连接与认证”重新保存。",
    "physical_route_not_confirmed": "登录页没有走已绑定的网卡，请检查 VPN 或 Clash TUN。",
    "proxy_or_auth_control_failed": "代理调整或网页登录失败。请查看诊断与日志。",
    "manual_proxy_change_preserved": "你手动修改的代理设置已保留。确认网络正常后可以恢复自动重连。",
    "proxy_restore_failed": "临时代理设置尚未还原。请检查 Clash 是否正在运行。",
    "proxy_health_failed": "外网已可直连。请检查 Clash 代理设置。",
    "clash_unavailable_after_restore": "网络已恢复，暂时读不到 Clash 状态。请检查 Clash 是否正在运行。",
    "network_changed_or_paused": "网络已切换或自动重连已暂停，本次登录已结束。",
    "network_identity_mismatch": "请接入原来的网线或 Wi-Fi，也可以重新绑定当前网络。",
    "network_inspection_unavailable": "读不到网络状态，请检查 Windows 网络设置。",
    "wlan_identity_unavailable": "请检查 Windows 是否允许应用读取 Wi-Fi 名称。",
    "wlan_access_denied": "请在 Windows 设置中检查 Wi-Fi 和位置权限。",
    "target_adapter_not_unique": "无法确认当前 Wi-Fi 网卡，请检查无线连接。",
    "wired_adapter_not_found": "找不到已绑定的有线网卡，请检查网线或重新绑定。",
    "ethernet_inspection_unavailable": "读不到有线网卡状态，请检查 Windows 网络设置。",
    "consecutive_probe_failure": "网络检测暂未通过，程序会继续检查。",
    "retry_delay": "稍后会自动再试。",
    "authentication_or_connectivity_failed": "网页登录或联网检查未成功，稍后会自动再试。",
    "portal_session_active": "校园网登录仍有效，外网暂时未恢复。",
    "login_unconfirmed": "暂时无法确认是否登录成功。请打开登录页查看。",
    "untrusted_redirect": "登录页跳到了其他站点。请检查登录网址。",
    "local_guard_error": "自动重连遇到问题，请查看诊断与日志。",
    "invalid_saved_configuration": "保存的配置无法读取。请检查“连接与认证”中的设置。",
    "captcha": "网页要求验证码，请手动打开登录页完成验证。",
    "credential_error": "账号或密码被拒绝。请更换账号或密码后重试。",
    "account_restricted": "账号可能欠费、受限或过期，请手动打开登录页查看。",
    "page_changed": "找不到符合配置的登录表单，请重新检查登录页。",
}


@dataclass(frozen=True)
class Credentials:
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class GuardStatus:
    state: State
    reason: str = ""
    failures: int = 0
    updated_at: float = 0
