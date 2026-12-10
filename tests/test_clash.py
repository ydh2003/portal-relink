import pytest

from internet_guard.clash import ClashClient


def test_local_controller_only(tmp_path):
    path = tmp_path / 'clash.yaml'
    path.write_text('external-controller: "public.example:9090"\nsecret: dummy\n')
    client = ClashClient(str(path))
    with pytest.raises(ValueError):
        client._controller()
    assert not client.read().available


def test_tun_patch_preserves_other_fields(tmp_path, monkeypatch):
    path = tmp_path / 'clash.yaml'
    path.write_text('external-controller: "127.0.0.1:9090"\nsecret: dummy\n')
    client = ClashClient(str(path))
    current = {'tun': {'enable': True, 'stack': 'gvisor', 'auto-route': True, 'device': 'Mihomo'},
               'mode': 'rule', 'mixed-port': 7897}
    bodies = []
    def request(method, route, body=None):
        if method == 'PATCH':
            bodies.append(body)
            current['tun'] = dict(body['tun'])
            return {}
        return current
    monkeypatch.setattr(client, '_request', request)
    monkeypatch.setattr(client, '_instance', lambda *_: 'test-process:123')
    identity = client.read().identity
    client.set_tun(False, identity)
    assert bodies == [{'tun': {'enable': False, 'stack': 'gvisor', 'auto-route': True, 'device': 'Mihomo'}}]
    assert current['mode'] == 'rule'


def test_secret_not_in_repr_or_remote_headers(tmp_path):
    path = tmp_path / 'clash.yaml'
    path.write_text('external-controller: "127.0.0.1:9090"\nsecret: "bad\\r\\nheader"\n')
    with pytest.raises(ValueError):
        ClashClient(str(path))._controller()


def test_controller_restart_changes_identity(tmp_path, monkeypatch):
    path = tmp_path / "clash.yaml"
    path.write_text('external-controller: "127.0.0.1:9090"\n')
    client = ClashClient(str(path))
    monkeypatch.setattr(client, "_request", lambda *_: {"tun": {"enable": True}})
    instance = ["first:1"]
    monkeypatch.setattr(client, "_instance", lambda *_: instance[0])
    first = client.read().identity
    instance[0] = "second:2"
    assert first and client.read().identity != first
    with pytest.raises(OSError):
        client.set_tun(False, first)


def test_unconfirmed_controller_process_blocks_tun_writes(tmp_path, monkeypatch):
    path = tmp_path / "clash.yaml"
    path.write_text('external-controller: "127.0.0.1:9090"\n')
    client = ClashClient(str(path))
    calls = []
    def request(method, *_):
        calls.append(method)
        return {"tun": {"enable": True}}
    monkeypatch.setattr(client, "_request", request)
    monkeypatch.setattr(client, "_instance", lambda *_: "")
    with pytest.raises(OSError):
        client.set_tun(False, "")
    assert "PATCH" not in calls
