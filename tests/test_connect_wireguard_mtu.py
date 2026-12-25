"""Every WireGuard configuration this client writes sets the same MTU, 1200.

wg-quick's default 1420 plus WireGuard's 80 bytes exceeds a 1460-byte GCP VPC path, and 1280 exceeds the
1280 bytes that a machine behind a router's own tunnel gets in all. Such a path silently drops full-size
packets: a login works, and a file nearly stands still.
"""

import configparser

from tests.test_confidential_placement_identity import Harness
from tests.test_confidential_placement_identity import _discovery as _connect_discovery


def _interface(conf_text):
    parser = configparser.ConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(conf_text)
    return dict(parser["Interface"])


def test_connect_writes_the_mtu_in_the_interface_section(monkeypatch, tmp_path):
    harness = Harness(monkeypatch, tmp_path, discovery=_connect_discovery(ssh_port=2202))
    result = harness.run("connect", "--wg-quick")
    assert result.exit_code == 0, result.output
    (conf,) = tmp_path.glob("*.conf")
    interface = _interface(conf.read_text())
    assert interface["MTU"] == "1200"
    assert set(interface) == {"PrivateKey", "Address", "MTU"}


def test_a_vms_tunnel_has_the_same_mtu():
    from chutes.entrypoint import owner_vm, vms_tunnel

    state = {"keys": {"wireguard_private_key": "a"}, "boot": {"client_address": "10.66.0.2/32", "server_public_key": "b", "overlay_server_ip": "10.66.0.1"}}
    interface = _interface(owner_vm.tunnel_config(state, {"endpoint": {"host": "192.0.2.1", "wg_port": 31000}}))
    assert interface["MTU"] == str(vms_tunnel.MTU) == "1200"
