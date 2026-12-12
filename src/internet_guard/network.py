"""Read-only Windows adapter inspection."""
import ctypes as c
import hashlib
import socket
import struct
import sys
import uuid
from ctypes import wintypes as w
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from ipaddress import IPv4Address, IPv4Network
from urllib.parse import urlsplit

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


class InterfaceType(IntEnum):
    ETHERNET = 6
    WIFI = 71


class InterfaceFlag(IntFlag):
    HARDWARE = 0x01
    NOT_MEDIA_CONNECTED = 0x10


class PhysicalMedium(IntEnum):
    UNSPECIFIED = 0
    ETHERNET = 14


class MediaState(IntEnum):
    CONNECTED = 1
    DISCONNECTED = 2


class InterfaceRow(c.Structure):
    """Windows SDK MIB_IF_ROW2 layout, including the native statistics tail."""

    _fields_ = [
        ("luid", c.c_uint64), ("index", w.ULONG), ("guid", GUID),
        ("alias", w.WCHAR * 257), ("description", w.WCHAR * 257),
        ("physical_address_length", w.ULONG), ("physical_address", w.BYTE * 32),
        ("permanent_physical_address", w.BYTE * 32), ("mtu", w.ULONG),
        ("type", w.ULONG), ("tunnel_type", w.ULONG), ("media_type", w.ULONG),
        ("physical_medium", w.ULONG), ("access_type", w.ULONG), ("direction_type", w.ULONG),
        ("flags", w.BYTE), ("oper_status", w.ULONG), ("admin_status", w.ULONG),
        ("media_state", w.ULONG), ("network_guid", GUID), ("connection_type", w.ULONG),
        ("transmit_speed", c.c_uint64), ("receive_speed", c.c_uint64),
        ("in_octets", c.c_uint64), ("in_unicast_packets", c.c_uint64),
        ("in_nonunicast_packets", c.c_uint64), ("in_discards", c.c_uint64),
        ("in_errors", c.c_uint64), ("in_unknown_protocols", c.c_uint64),
        ("in_unicast_octets", c.c_uint64), ("in_multicast_octets", c.c_uint64),
        ("in_broadcast_octets", c.c_uint64), ("out_octets", c.c_uint64),
        ("out_unicast_packets", c.c_uint64), ("out_nonunicast_packets", c.c_uint64),
        ("out_discards", c.c_uint64), ("out_errors", c.c_uint64),
        ("out_unicast_octets", c.c_uint64), ("out_multicast_octets", c.c_uint64),
        ("out_broadcast_octets", c.c_uint64), ("out_queue_length", c.c_uint64),
    ]


class InterfaceTable(c.Structure):
    _fields_ = [("count", w.ULONG), ("rows", InterfaceRow * 1)]


@dataclass(frozen=True)
class EthernetAdapter:
    guid: str
    alias: str
    index: int
    status: str
    ipv4: str
    gateway: str


@dataclass(frozen=True)
class EthernetDiagnostics:
    adapters: tuple[EthernetAdapter, ...] = ()
    error: str = ""


class BoundWiredNetwork:
    def __init__(self, host, native):
        self.host = host
        self.native = native

    def snapshot(self, config):
        result = self.native.ethernet()
        adapter = next((item for item in result.adapters if item.guid.lower() == config.interface_guid.lower()), None)
        if adapter is None:
            return NetworkSnapshot(error=result.error or "wired_adapter_not_found")
        connected = adapter.status in {"link_ready", "waiting_for_ipv4", "waiting_for_gateway"}
        fingerprint = (self.native.gateway_fingerprint(adapter.index, adapter.gateway)
                       if adapter.status == "link_ready" else "")
        return NetworkSnapshot(guid=adapter.guid, alias=adapter.alias, connected=connected, ipv4=adapter.ipv4,
                               gateway=adapter.gateway, index=adapter.index,
                               route_index=self.native.route_index(self.host, bound_index=adapter.index)
                               if connected and self.host else 0,
                               gateway_fingerprint=fingerprint)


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


def _ipv4_adapters(api):
    size = w.ULONG(16384)
    for _ in range(3):
        buf = c.create_string_buffer(size.value)
        result = api.GetAdaptersAddresses(socket.AF_INET, 0x80, None, buf, c.byref(size))
        if result == 0:
            break
        if result == 232:  # ERROR_NO_DATA: there may still be link-layer interfaces.
            return
        if result != 111:  # ERROR_BUFFER_OVERFLOW
            raise OSError(result)
    else:
        raise OSError("adapters_buffer")
    node = c.cast(buf, c.POINTER(Adapter))
    while node:
        adapter = node.contents
        yield adapter
        node = adapter.next


def _interface_rows(api):
    table = c.POINTER(InterfaceTable)()
    result = api.GetIfTable2(c.byref(table))
    if result != 0 or not table:
        raise OSError(result)
    try:
        base = c.addressof(table.contents) + InterfaceTable.rows.offset
        for offset in range(table.contents.count):
            yield InterfaceRow.from_address(base + offset * c.sizeof(InterfaceRow))
    finally:
        api.FreeMibTable(table)


def _ethernet_status(row, addresses, gateways):
    if row.admin_status == 2:  # NET_IF_ADMIN_STATUS_DOWN
        return "disabled"
    if row.media_state == MediaState.DISCONNECTED or row.flags & InterfaceFlag.NOT_MEDIA_CONNECTED:
        return "disconnected"
    if row.media_state != MediaState.CONNECTED or row.oper_status != 1:  # IfOperStatusUp
        return "link_unavailable"
    if not addresses:
        return "waiting_for_ipv4"
    if not gateways:
        return "waiting_for_gateway"
    return "link_ready"


def _best_ipv4_interface(api, address):
    route_index = w.DWORD()
    destination = c.create_string_buffer(16)
    destination[0:2] = socket.AF_INET.to_bytes(2, "little")
    destination[4:8] = socket.inet_aton(address)
    if api.GetBestInterfaceEx(destination, c.byref(route_index)) != 0:
        return 0
    return route_index.value


def _gateway_fingerprint(api, index, address):
    """Read the IPv4 neighbor table using the MIB_IPNETROW layout."""
    gateway = socket.inet_aton(address)
    gateway_index = int.from_bytes(gateway, "little")
    size = w.ULONG()
    if api.GetIpNetTable(None, c.byref(size), False) != 122:  # ERROR_INSUFFICIENT_BUFFER
        return ""
    for _ in range(3):
        data = c.create_string_buffer(size.value)
        result = api.GetIpNetTable(data, c.byref(size), False)
        if result == 0:
            break
        if result != 122:
            return ""
    else:
        return ""
    row = struct.Struct("<II8sII")
    count, = struct.unpack_from("<I", data)
    for offset in range(count):
        interface, length, mac, ipv4, kind = row.unpack_from(data, 4 + offset * row.size)
        if interface == index and ipv4 == gateway_index and length == 6 and kind in (3, 4) and any(mac[:length]):
            return hashlib.sha256(gateway + mac[:length]).hexdigest()
    return ""


class WindowsNetwork:
    def route_index(self, address, *, bound_index=0):
        if sys.platform != "win32":
            return 0
        try:
            return self._route_index(c.WinDLL("iphlpapi", use_last_error=True), address, bound_index)
        except OSError:
            return 0

    @staticmethod
    def _route_index(ip, host, bound_index):
        if not host:
            return 0
        try:
            addresses = {IPv4Address(host)}
        except ValueError:
            try:
                addresses = {IPv4Address(item[4][0]) for item in socket.getaddrinfo(
                    host, None, socket.AF_INET, socket.SOCK_STREAM)}
            except OSError:
                return 0
        indices = {_best_ipv4_interface(ip, str(address)) for address in addresses}
        index = indices.pop() if len(indices) == 1 else 0
        if (not bound_index or index == bound_index) and any(
                address in IPv4Network("198.18.0.0/15") for address in addresses):
            return 0  # a Clash fake address can identify a detour, not a direct route
        return index

    def gateway_fingerprint(self, index, address):
        if sys.platform != "win32" or not address:
            return ""
        try:
            return _gateway_fingerprint(c.WinDLL("iphlpapi", use_last_error=True), index, address)
        except (OSError, struct.error):
            return ""

    def ethernet(self):
        if sys.platform != "win32":
            return EthernetDiagnostics(error="windows_required")
        try:
            ip = c.WinDLL("iphlpapi", use_last_error=True)
            return self._ethernet(ip)
        except Exception:
            return EthernetDiagnostics(error="ethernet_inspection_unavailable")

    def _ethernet(self, ip):
        addressing = {
            (adapter.index, adapter.name.decode("ascii").strip("{}").lower()): (
                tuple(ipv4 for ipv4 in _addresses(adapter.unicast)
                      if ipv4 != "0.0.0.0" and not ipv4.startswith("169.254.")),
                tuple(gateway for gateway in _addresses(adapter.gateway) if gateway != "0.0.0.0"),
            )
            for adapter in _ipv4_adapters(ip)
            if adapter.type == InterfaceType.ETHERNET
        }
        adapters = []
        for row in _interface_rows(ip):
            if (row.type != InterfaceType.ETHERNET or not row.flags & InterfaceFlag.HARDWARE
                    or row.physical_medium not in (PhysicalMedium.ETHERNET, PhysicalMedium.UNSPECIFIED)):
                continue
            guid = row.guid.text()
            addresses, gateways = addressing.get((row.index, guid), ((), ()))
            status = _ethernet_status(row, addresses, gateways)
            adapters.append(EthernetAdapter(
                guid, row.alias, row.index, status, next(iter(addresses), ""), next(iter(gateways), ""),
            ))
        return EthernetDiagnostics(tuple(adapters))

    def snapshot(self, config):
        if sys.platform != "win32":
            return NetworkSnapshot(error="windows_required")
        try:
            return self._snapshot(config)
        except Exception:
            return NetworkSnapshot(error="network_inspection_unavailable")

    def wifi_connections(self):
        """Local connected adapters only; never scan for nearby wireless networks."""
        if sys.platform != "win32":
            return ()
        try:
            ip = c.WinDLL("iphlpapi", use_last_error=True)
            snapshots = []
            for row in self._wifi_adapters(ip):
                if row[2] != 1:
                    continue
                try:
                    snapshots.append(self._wifi_snapshot(ip, row, ""))
                except (UnicodeError, OSError):
                    snapshots.append(NetworkSnapshot(error="wlan_identity_unavailable"))
            return tuple(snapshots)
        except Exception:
            return (NetworkSnapshot(error="network_inspection_unavailable"),)

    @staticmethod
    def _wifi_adapters(ip):
        for a in _ipv4_adapters(ip):
            if a.type == InterfaceType.WIFI:
                guid = a.name.decode("ascii").strip("{}").lower()
                yield (guid, a.friendly_name, a.status, a.index,
                       _addresses(a.unicast), _addresses(a.gateway), _addresses(a.dns))

    def _snapshot(self, config):
        ip = c.WinDLL("iphlpapi", use_last_error=True)
        adapters = list(self._wifi_adapters(ip))
        if config.interface_guid:
            adapters = [row for row in adapters if row[0] == config.interface_guid.lower()]
        elif config.interface_alias:
            adapters = [row for row in adapters if row[1] == config.interface_alias]
        else:
            adapters = [row for row in adapters if row[2] == 1]
        if len(adapters) != 1:
            return NetworkSnapshot(error="target_adapter_not_unique")
        return self._wifi_snapshot(ip, adapters[0], config.portal_origin)

    def _wifi_snapshot(self, ip, adapter, portal_origin):
        guid, alias, status, index, addresses, gateways, dns = adapter
        ssid, wlan_error = self._ssid(guid)
        address = next((x for x in addresses if x != "0.0.0.0" and not x.startswith("169.254.")), "")
        route_index = self._route_index(ip, urlsplit(portal_origin).hostname, index)
        return NetworkSnapshot(guid, alias, ssid, status == 1, address,
                               gateways[0] if gateways else "", dns, index, route_index, wlan_error)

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
