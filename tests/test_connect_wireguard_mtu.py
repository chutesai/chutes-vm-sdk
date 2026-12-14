"""The `chutes connect` WireGuard interface sets MTU 1280.

wg-quick's default 1420 plus WireGuard's 80 bytes exceeds a 1460-byte GCP VPC path, which silently
drops the guest's full-size encapsulated packets and stalls bulk transfers over the tunnel.
"""

import configparser

from tests.test_confidential_placement_identity import Harness
from tests.test_confidential_placement_identity import _discovery as _connect_discovery


def _interface(conf_text):
    parser = configparser.ConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(conf_text)
    return dict(parser["Interface"])


def test_connect_writes_mtu_1280_in_the_interface_section(monkeypatch, tmp_path):
    harness = Harness(monkeypatch, tmp_path, discovery=_connect_discovery(ssh_port=2202))
    result = harness.run("connect", "--wg-quick")
    assert result.exit_code == 0, result.output
    (conf,) = tmp_path.glob("*.conf")
    interface = _interface(conf.read_text())
    assert interface["MTU"] == "1280"
    assert set(interface) == {"PrivateKey", "Address", "MTU"}
