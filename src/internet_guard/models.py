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
    State.PAUSED: "已暂停（自动认证关闭）", State.WAIT_NETWORK: "等待网络连接或 IP",
    State.WRONG_NETWORK: "非目标网络或无法确认网络身份", State.CHECKING: "正在检测网络",
    State.ONLINE: "网络正常", State.AUTH_REQUIRED: "已识别认证拦截",
    State.PROXY_ADJUSTING: "正在临时调整代理", State.AUTHENTICATING: "正在重新认证",
    State.VERIFYING: "正在验证恢复", State.BACKOFF: "暂时失败，等待重试",
    State.USER_ACTION: "需要人工处理", State.RESTORE_PENDING: "代理恢复待处理",
    State.PROXY_FAULT: "直连正常，但代理通路异常",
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

    @property
    def identity(self):
        return self.guid, self.ssid, self.ipv4, self.gateway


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
    "setup_not_verified": "请先完成页面和探测地址校准。",
    "credentials_unavailable": "无法读取本地凭据，请在设置中重新保存。",
    "physical_route_not_confirmed": "认证服务器未确认走目标物理网卡，请检查 VPN / TUN。",
    "proxy_or_auth_control_failed": "代理控制或认证过程失败，请检查本地状态。",
    "manual_proxy_change_preserved": "检测到人工代理改动，已保留；确认后再恢复守护。",
    "proxy_restore_failed": "代理原状态尚未恢复，已保留恢复记录并停止新认证。",
    "proxy_health_failed": "直连正常，但原代理通路不可用，请检查 Clash。",
    "clash_unavailable_after_restore": "认证已恢复，但无法读取 Clash 状态。",
    "network_changed_or_paused": "网络身份改变或守护已暂停，已取消旧认证流程。",
    "network_identity_mismatch": "当前不是已绑定的目标网络。",
    "network_inspection_unavailable": "无法读取网络状态，请检查系统权限。",
    "wlan_identity_unavailable": "无法读取 Wi-Fi 身份，请检查 Windows Wi-Fi / 位置权限。",
    "wlan_access_denied": "Wi-Fi 查询权限受限；不会静默提权。",
    "target_adapter_not_unique": "未找到唯一匹配的物理 Wi-Fi 网卡。",
    "wired_adapter_not_found": "未找到已绑定的有线网卡。",
    "ethernet_inspection_unavailable": "无法读取物理有线网卡状态。",
    "consecutive_probe_failure": "探测失败，尚未达到重登阈值。",
    "retry_delay": "正在按退避间隔等待重试。",
    "authentication_or_connectivity_failed": "认证或外网验证未成功，将限速重试。",
    "portal_session_active": "校园网会话仍有效，外网探测暂未恢复。",
    "login_unconfirmed": "暂未确认登录结果。守护将继续检查会话和外网状态。",
    "untrusted_redirect": "跳转到不可信认证地址，已停止提交凭据。",
    "local_guard_error": "本地守护异常，请查看诊断和日志。",
    "invalid_saved_configuration": "保存的配置无效，已关闭自动认证；请检查 config.json。",
    "captcha": "出现验证码，需要人工完成。",
    "credential_error": "账号或密码被拒绝，请修改凭据后恢复。",
    "account_restricted": "账号可能欠费、受限或过期，需要人工处理。",
    "page_changed": "登录页面规则不匹配，请重新校准。",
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
