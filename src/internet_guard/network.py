"""Read-only Windows adapter/WLAN inspection. Never reconnects or changes routes."""
import ctypes as c
import socket
import sys
import uuid
from ctypes import wintypes as w

from .models import NetworkSnapshot


class SocketAddress(c.Structure):
    _fields_ = [("address", c.c_void_p), ("length", c.c_int)]


class AddressNode(c.Structure):
    pass


AddressNode._fields_ = [("length", w.DWORD), ("flags", w.DWORD),
                        ("next", c.POINTER(AddressNode)), ("socket", SocketAddress)]


class Adapter(c.Structure):
    pass


Adapter._fields_ = [
    ("length", w.DWORD), ("index", w.DWORD), ("next", c.POINTER(Adapter)),
    ("name", c.c_char_p), ("unicast", c.POINTER(AddressNode)),
    ("anycast", c.c_void_p), ("multicast", c.c_void_p), ("dns", c.POINTER(AddressNode)),
    ("dns_suffix", w.LPWSTR), ("description", w.LPWSTR), ("friendly_name", w.LPWSTR),
    ("physical_address", c.c_ubyte * 8), ("physical_length", w.DWORD),
    ("flags", w.DWORD), ("mtu", w.DWORD), ("type", w.DWORD), ("status", w.DWORD),
    ("ipv6_index", w.DWORD), ("zones", w.DWORD * 16), ("prefix", c.c_void_p),
    ("tx_speed", c.c_ulonglong), ("rx_speed", c.c_ulonglong), ("wins", c.c_void_p),
    ("gateway", c.POINTER(AddressNode)), ("ipv4_metric", w.DWORD), ("ipv6_metric", w.DWORD),
]


class GUID(c.Structure):
    _fields_ = [("a", w.DWORD), ("b", w.WORD), ("c", w.WORD), ("d", c.c_ubyte * 8)]

    def text(self):
        return str(uuid.UUID(bytes_le=c.string_at(c.byref(self), 16)))


class WlanInfo(c.Structure):
    _fields_ = [("guid", GUID), ("description", w.WCHAR * 256), ("state", w.DWORD)]


class SSID(c.Structure):
    _fields_ = [("length", w.DWORD), ("data", c.c_ubyte * 32)]


class Association(c.Structure):
    _fields_ = [("ssid", SSID), ("bss_type", w.DWORD), ("bssid", c.c_ubyte * 6),
                ("phy_type", w.DWORD), ("phy_index", w.DWORD), ("signal", w.DWORD),
                ("rx_rate", w.DWORD), ("tx_rate", w.DWORD)]


class Connection(c.Structure):
    _fields_ = [("state", w.DWORD), ("mode", w.DWORD), ("profile", w.WCHAR * 256),
                ("association", Association), ("security", w.DWORD * 4)]


def _addresses(node):
    values = []
    while node:
        item = node.contents
        if item.socket.address and item.socket.length >= 8:
            raw = c.string_at(item.socket.address, item.socket.length)
            if int.from_bytes(raw[:2], "little") == socket.AF_INET:
                values.append(socket.inet_ntoa(raw[4:8]))
        node = item.next
    return tuple(values)


class WindowsNetwork:
    def snapshot(self, config):
        if sys.platform != "win32":
            return NetworkSnapshot(error="windows_required")
        try:
            return self._snapshot(config)
        except Exception:
            return NetworkSnapshot(error="network_inspection_unavailable")

    def _snapshot(self, config):
        ip = c.WinDLL("iphlpapi", use_last_error=True)
        size = w.ULONG(16384)
        for _ in range(3):
            buf = c.create_string_buffer(size.value)
            result = ip.GetAdaptersAddresses(socket.AF_INET, 0x80, None, buf, c.byref(size))
            if result == 0:
                break
            if result != 111:
                raise OSError(result)
        else:
            raise OSError("adapters_buffer")
        adapters = []
        node = c.cast(buf, c.POINTER(Adapter))
        while node:
            a = node.contents
            guid = a.name.decode("ascii").strip("{}").lower()
            # Only a physical 802.11 adapter is eligible, not an Ethernet/TUN VPN.
            if a.type == 71 and (guid == config.interface_guid.lower() if config.interface_guid
                                else a.friendly_name == config.interface_alias):
                adapters.append((guid, a.friendly_name, a.status, a.index,
                                 _addresses(a.unicast), _addresses(a.gateway), _addresses(a.dns)))
            node = a.next
        if len(adapters) != 1:
            return NetworkSnapshot(error="target_adapter_not_unique")
        guid, alias, status, index, addresses, gateways, dns = adapters[0]
        ssid, wlan_error = self._ssid(guid)
        address = next((x for x in addresses if not x.startswith("169.254.")), "")
        route_index = w.DWORD()
        destination = c.create_string_buffer(16)
        destination[0:2] = socket.AF_INET.to_bytes(2, "little")
        from urllib.parse import urlsplit
        destination[4:8] = socket.inet_aton(urlsplit(config.portal_origin).hostname)
        if ip.GetBestInterfaceEx(destination, c.byref(route_index)) != 0:
            route_index.value = 0
        return NetworkSnapshot(guid, alias, ssid, status == 1, address,
                               gateways[0] if gateways else "", dns, index, route_index.value, wlan_error)

    def _ssid(self, wanted):
        api = c.WinDLL("wlanapi", use_last_error=True)
        handle = w.HANDLE()
        version = w.DWORD()
        if api.WlanOpenHandle(2, None, c.byref(version), c.byref(handle)):
            return "", "wlan_access_denied"
        listing = c.c_void_p()
        try:
            result = api.WlanEnumInterfaces(handle, None, c.byref(listing))
            if result:
                return "", "wlan_access_denied"
            count = c.cast(listing, c.POINTER(w.DWORD))[0]
            for i in range(count):
                info = WlanInfo.from_address(listing.value + 8 + i * c.sizeof(WlanInfo))
                if info.guid.text() != wanted:
                    continue
                if info.state != 1:
                    return "", ""
                data = c.c_void_p()
                size = w.DWORD()
                kind = w.DWORD()
                code = api.WlanQueryInterface(handle, c.byref(info.guid), 7, None,
                                             c.byref(size), c.byref(data), c.byref(kind))
                # wlan_intf_opcode_current_connection = 7 (not 6/channel_number).
                if code:
                    return "", "wlan_identity_unavailable"
                try:
                    conn = c.cast(data, c.POINTER(Connection)).contents
                    value = bytes(conn.association.ssid.data[:conn.association.ssid.length])
                    return value.decode("utf-8", "strict"), ""
                finally:
                    api.WlanFreeMemory(data)
            return "", "wlan_interface_missing"
        finally:
            if listing:
                api.WlanFreeMemory(listing)
            api.WlanCloseHandle(handle, None)
