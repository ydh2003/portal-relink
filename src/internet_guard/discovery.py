"""Read-only local discovery. A suggestion is not a binding or portal approval."""
import time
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
    uncertain: frozenset[str] = frozenset()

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

    def automatic(self, profiles):
        # A running guard owns its connection even if another adapter becomes preferred.
        if profiles.config.enabled and (self.match(profiles.binding) or profiles.access in self.uncertain):
            return None
        candidates = self.choices
        if len(candidates) > 1:
            candidates = tuple(c for c in candidates if self.preferred_index and c.index == self.preferred_index)
        if len(candidates) != 1:
            return None
        choice = candidates[0]
        item = profiles.find(choice.binding)
        if item and item.access == choice.access and item.auto_switch:
            return choice
        return None


class AutoSwitch:
    """Debounce arrivals and suppress the current connection after a manual override."""
    STABLE_SECONDS = 2
    MAX_GAP = 12

    def __init__(self):
        self.pending = None
        self.held = {}  # binding key -> first reliable absence, if any
        self.hold_first_scan = False

    def hold(self, discovery, current=None):
        self.pending = None
        self.hold_first_scan = discovery is None
        if discovery:
            self.held.update((choice.binding.key, None) for choice in discovery.choices)
        if current:
            self.held[current.key] = None

    def release(self, binding):
        self.pending = None
        self.hold_first_scan = False
        self.held.pop(binding.key, None)

    def observe(self, profiles, discovery, *, allowed=True, now=None):
        now = time.monotonic() if now is None else now
        if self.hold_first_scan:
            self.hold(discovery)
        connected = {c.binding.key for c in discovery.choices}
        for key, since in list(self.held.items()):
            access = "wifi" if key[1] else "wired"
            if key in connected or access in discovery.uncertain:
                self.held[key] = None
            elif since is None or now - since > self.MAX_GAP:
                self.held[key] = now
            elif now - since >= self.STABLE_SECONDS:
                del self.held[key]

        choice = discovery.automatic(profiles) if allowed else None
        if not choice or choice.binding.key in self.held:
            self.pending = None
            return None
        if not self.pending or self.pending[0] != choice or now - self.pending[1] > self.MAX_GAP:
            self.pending = choice, now
        elif self.confirmed(choice, now):
            return choice
        return None

    def confirmed(self, choice, now):
        return (self.pending is not None and self.pending[0] == choice
                and self.STABLE_SECONDS <= now - self.pending[1] <= self.MAX_GAP)


def discover_networks(native):
    choices, hints = [], []
    uncertain = set()
    wired = native.ethernet()
    if wired.error:
        uncertain.add("wired")
        hints.append("无法读取有线网卡。")
    for adapter in wired.adapters:
        if adapter.status in ("waiting_for_ipv4", "waiting_for_gateway"):
            uncertain.add("wired")
            hints.append("网线已连接，正在等待 IP 和网关。")
        if adapter.status != "link_ready" or not adapter.guid or not adapter.ipv4 or not adapter.gateway:
            continue
        fingerprint = native.gateway_fingerprint(adapter.index, adapter.gateway)
        if not fingerprint:
            uncertain.add("wired")
            hints.append("正在等待确认有线网关。")
            continue
        binding = NetworkBinding(adapter.guid, adapter.alias, gateway_fingerprint=fingerprint)
        choices.append(DetectedNetwork("wired", binding, adapter.index))
    for wifi in native.wifi_connections():
        if wifi.error or (wifi.connected and not (wifi.guid and wifi.ssid)):
            uncertain.add("wifi")
        if wifi.error in ("wlan_access_denied", "wlan_identity_unavailable"):
            hints.append("无法获取 Wi-Fi 名称，请检查 Windows 位置权限。")
        elif wifi.error or (wifi.connected and not (wifi.guid and wifi.ssid)):
            hints.append("暂时无法识别 Wi-Fi。")
        elif wifi.connected:
            if not wifi.ipv4 or not wifi.gateway or wifi.gateway == "0.0.0.0":
                uncertain.add("wifi")
                hints.append("Wi-Fi 已连接，正在等待 IP 和网关。")
                continue
            binding = NetworkBinding(wifi.guid, wifi.alias, wifi.ssid)
            choices.append(DetectedNetwork("wifi", binding, wifi.index))
    # A local routing-table lookup for a documentation address, not a network request.
    preferred = native.route_index("192.0.2.1") if len(choices) > 1 else 0
    return Discovery(tuple(choices), tuple(dict.fromkeys(hints)), preferred, frozenset(uncertain))
