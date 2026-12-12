"""Read-only local discovery. A suggestion is not a binding or portal approval."""
from dataclasses import dataclass

from .profiles import NetworkBinding


@dataclass(frozen=True)
class DetectedNetwork:
    access: str
    binding: NetworkBinding
    index: int


@dataclass(frozen=True)
class Discovery:
    choices: tuple[DetectedNetwork, ...] = ()
    hints: tuple[str, ...] = ()
    preferred_index: int = 0

    def match(self, binding):
        return next((item for item in self.choices if item.binding.key == binding.key), None)

    def suggestion(self, profiles):
        if self.match(profiles.binding):
            return None
        # Prefer a single previously configured network; do not guess between
        # equally plausible choices or infer a provider from an SSID.
        known = [item for item in self.choices if profiles.find(item.binding)]
        candidates = known or self.choices
        if len(candidates) == 1:
            return candidates[0]
        if self.preferred_index:
            return next((item for item in candidates if self.preferred_index == item.index), None)
        return None


def discover_networks(native):
    choices, hints = [], []
    wired = native.ethernet()
    if wired.error:
        hints.append("无法读取有线网卡。")
    for adapter in wired.adapters:
        if adapter.status in ("waiting_for_ipv4", "waiting_for_gateway"):
            hints.append("网线已连接，正在等待 IP 和网关。")
        if adapter.status != "link_ready" or not adapter.guid or not adapter.ipv4 or not adapter.gateway:
            continue
        fingerprint = native.gateway_fingerprint(adapter.index, adapter.gateway)
        if not fingerprint:
            hints.append("正在等待确认有线网关。")
            continue
        binding = NetworkBinding(adapter.guid, adapter.alias, gateway_fingerprint=fingerprint)
        choices.append(DetectedNetwork("wired", binding, adapter.index))
    for wifi in native.wifi_connections():
        if wifi.error in ("wlan_access_denied", "wlan_identity_unavailable"):
            hints.append("无法获取 Wi-Fi 名称，请检查 Windows 位置权限。")
        elif wifi.error or (wifi.connected and not (wifi.guid and wifi.ssid)):
            hints.append("暂时无法识别 Wi-Fi。")
        elif wifi.connected:
            if not wifi.ipv4 or not wifi.gateway or wifi.gateway == "0.0.0.0":
                hints.append("Wi-Fi 已连接，正在等待 IP 和网关。")
                continue
            binding = NetworkBinding(wifi.guid, wifi.alias, wifi.ssid)
            choices.append(DetectedNetwork("wifi", binding, wifi.index))
    # A local routing-table lookup for a documentation address, not a network request.
    preferred = native.route_index("192.0.2.1") if len(choices) > 1 else 0
    return Discovery(tuple(choices), tuple(dict.fromkeys(hints)), preferred)
