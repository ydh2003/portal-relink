import uuid
from types import SimpleNamespace

import pytest

from internet_guard import network


def make_row(index, **overrides):
    guid = network.GUID.from_buffer_copy(uuid.UUID(int=index).bytes_le)
    fields = {
        "index": index, "guid": guid, "alias": f"Adapter {index}",
        "type": network.InterfaceType.ETHERNET, "flags": network.InterfaceFlag.HARDWARE,
        "physical_medium": network.PhysicalMedium.ETHERNET,
        "media_state": network.MediaState.CONNECTED, "oper_status": 1, "admin_status": 1,
    }
    return network.InterfaceRow(**(fields | overrides))


def make_addresses(row, *, ipv4=("192.0.2.10",), gateway=("192.0.2.1",), guid=None):
    return SimpleNamespace(index=row.index, type=row.type, unicast=ipv4, gateway=gateway,
                           name=f"{{{guid or row.guid.text()}}}".upper().encode("ascii"))


def test_ethernet_reports_only_physical_wired_adapters_and_their_own_addresses(monkeypatch):
    wired = make_row(1, physical_medium=network.PhysicalMedium.UNSPECIFIED)
    unplugged = make_row(2, media_state=network.MediaState.DISCONNECTED)
    waiting = make_row(3)
    reused_index = make_row(4)
    no_gateway = make_row(5)
    virtual = make_row(6, flags=0)
    wifi = make_row(7, type=network.InterfaceType.WIFI)
    wireless_with_ethernet_type = make_row(8, physical_medium=9)  # Native 802.11
    monkeypatch.setattr(network, "_interface_rows", lambda _: (
        wired, unplugged, waiting, reused_index, no_gateway, virtual, wifi, wireless_with_ethernet_type,
    ))
    monkeypatch.setattr(network, "_ipv4_adapters", lambda _: (
        make_addresses(wired), make_addresses(waiting, ipv4=("169.254.1.2", "0.0.0.0")),
        make_addresses(reused_index, guid=wired.guid.text()),
        make_addresses(no_gateway, gateway=("0.0.0.0",)), make_addresses(virtual), make_addresses(wifi),
    ))
    monkeypatch.setattr(network, "_addresses", tuple)

    result = network.WindowsNetwork()._ethernet(None)

    assert result.error == ""
    assert [(item.index, item.status, item.ipv4, item.gateway) for item in result.adapters] == [
        (1, "link_ready", "192.0.2.10", "192.0.2.1"),
        (2, "disconnected", "", ""),
        (3, "waiting_for_ipv4", "", "192.0.2.1"),
        (4, "waiting_for_ipv4", "", ""),
        (5, "waiting_for_gateway", "192.0.2.10", ""),
    ]


@pytest.mark.parametrize(("overrides", "status"), [
    ({"admin_status": 2}, "disabled"),
    ({"media_state": 0}, "link_unavailable"),
    ({"oper_status": 2}, "link_unavailable"),
    ({"flags": network.InterfaceFlag.HARDWARE | network.InterfaceFlag.NOT_MEDIA_CONNECTED}, "disconnected"),
])
def test_ethernet_status_checks_link_before_ipv4(overrides, status):
    assert network._ethernet_status(make_row(1, **overrides), ("192.0.2.10",), ("192.0.2.1",)) == status


def test_ethernet_distinguishes_empty_interfaces_from_inspection_errors(monkeypatch):
    monkeypatch.setattr(network.sys, "platform", "win32")
    monkeypatch.setattr(network.c, "WinDLL", lambda *_args, **_kwargs: None, raising=False)
    monkeypatch.setattr(network, "_ipv4_adapters", lambda _: ())
    monkeypatch.setattr(network, "_interface_rows", lambda _: ())
    inspector = network.WindowsNetwork()
    assert inspector.ethernet() == network.EthernetDiagnostics()

    def unavailable(_):
        raise OSError("enumeration failed")

    monkeypatch.setattr(network, "_interface_rows", unavailable)
    assert inspector.ethernet() == network.EthernetDiagnostics(error="ethernet_inspection_unavailable")


def test_hostname_route_distinguishes_direct_connection_from_clash_fake_ip(monkeypatch):
    routes = {"192.0.2.33": 12, "198.18.1.2": 18}
    resolved = ["192.0.2.33"]
    monkeypatch.setattr(network.socket, "getaddrinfo", lambda *args: [
        (2, 1, 6, "", (address, 0)) for address in resolved])
    monkeypatch.setattr(network, "_best_ipv4_interface", lambda _ip, address: routes[address])
    assert network.WindowsNetwork._route_index(None, "portal.fixture", 12) == 12
    resolved[:] = ["198.18.1.2"]
    assert network.WindowsNetwork._route_index(None, "portal.fixture", 12) == 18
    assert network.WindowsNetwork._route_index(None, "portal.fixture", 18) == 0
    resolved.append("192.0.2.33")
    assert network.WindowsNetwork._route_index(None, "portal.fixture", 12) == 0


def test_connected_wifi_inventory_skips_down_adapters_and_does_not_resolve_a_host(monkeypatch):
    inspector = network.WindowsNetwork()
    monkeypatch.setattr(network.sys, "platform", "win32")
    monkeypatch.setattr(network.c, "WinDLL", lambda *_args, **_kwargs: None, raising=False)
    monkeypatch.setattr(network.socket, "getaddrinfo", lambda *_: pytest.fail("must not look up a portal"))
    monkeypatch.setattr(network, "_addresses", tuple)
    rows = []
    for index, state in enumerate([1, 2, 1], 1):
        row = make_addresses(make_row(index, type=network.InterfaceType.WIFI))
        row.friendly_name, row.status, row.dns = f"wifi {index}", state, ()
        rows.append(row)
    monkeypatch.setattr(network, "_ipv4_adapters", lambda _: rows)
    monkeypatch.setattr(inspector, "_ssid", lambda guid: ("Campus", ""))
    assert [(i.index, i.ssid, i.route_index) for i in inspector.wifi_connections()] == [
        (1, "Campus", 0), (3, "Campus", 0)]
