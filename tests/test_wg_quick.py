"""``--wg-quick`` where AppArmor lets wg-quick read /etc/wireguard only, and the login name on a GPU machine."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from chutes import cli_contract
from chutes.entrypoint import confidential as c
from chutes.entrypoint import vms_containers


@pytest.fixture
def root(monkeypatch, tmp_path):
    """The commands run as root, on a folder of the test instead of /etc/wireguard."""
    ran, folder = [], tmp_path / "etc"

    def run(argv, **options):
        ran.append(argv)
        words = argv[1:] if argv[0] == "sudo" else argv
        code = 0
        if words[0] == "test":
            code = 0 if Path(words[2]).exists() else 1
        elif words[0] == "grep":
            code = 0 if words[2] in Path(words[3]).read_text().splitlines() else 1
        elif words[0] == "install":
            folder.mkdir(exist_ok=True)
            Path(words[5]).write_text(Path(words[4]).read_text())
        elif words[0] == "rm":
            Path(words[2]).unlink(missing_ok=True)
        return SimpleNamespace(returncode=code)

    monkeypatch.setattr(c.subprocess, "run", run)
    monkeypatch.setattr(c, "WG_QUICK_FOLDER", folder)
    monkeypatch.setattr(c, "WG_QUICK_RULE", tmp_path / "apparmor-wg-quick")
    config = tmp_path / "a home" / "chutesovm0.conf"
    config.parent.mkdir()
    config.write_text("[Interface]\nPrivateKey = secret\n")
    return SimpleNamespace(ran=ran, folder=folder, config=config, rule=tmp_path / "apparmor-wg-quick")


BACKEND = ["env", "WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go", "wg-quick"]


@pytest.mark.parametrize("sudo", [True, False])
def test_elsewhere_the_file_itself_is_used(root, sudo):
    assert c._wgquick(root.config, "up", sudo) == 0
    assert root.ran == [(["sudo", "-E"] if sudo else []) + [*BACKEND, "up", str(root.config)]] and not root.folder.exists()
    assert c.wgquick_name(root.config) == str(root.config)


@pytest.mark.parametrize("sudo", [["sudo"], []])
def test_with_the_rule_a_copy_lies_where_it_may_read(root, sudo):
    root.rule.write_text("")
    copy = root.folder / "chutesovm0.conf"
    assert c._wgquick(root.config, "up", bool(sudo)) == 0
    assert copy.read_text() == f"{c.WG_QUICK_MARK}\n[Interface]\nPrivateKey = secret\n"
    assert root.ran[-1] == [*sudo, *BACKEND, "up", "chutesovm0"] and all(argv[:1] == ["sudo"] for argv in root.ran) is bool(sudo)
    assert ["install", "-D", "-m", "600"] == root.ran[-2][len(sudo):][:4] and "-E" not in root.ran[-1]
    root.config.write_text("[Interface]\nPrivateKey = newer\n")
    assert c._wgquick(root.config, "up", bool(sudo)) == 0 and "newer" in copy.read_text()  # its own file, written anew
    assert c._wgquick(root.config, "down", bool(sudo)) == 0
    assert [*sudo, *BACKEND, "down", "chutesovm0"] in root.ran and not copy.exists()
    count = len(root.ran)
    assert c._wgquick(root.config, "down", bool(sudo)) == 1 and len(root.ran) == count + 2  # nothing of it is up
    assert c.wgquick_name(root.config) == "chutesovm0"


@pytest.mark.parametrize("action", ["up", "down"])
def test_somebody_else_s_file_is_never_touched(root, action, capsys):
    """`vms connect --iface wg0` beside the user's own /etc/wireguard/wg0.conf."""
    root.rule.write_text("")
    root.folder.mkdir()
    own = root.folder / "chutesovm0.conf"
    own.write_text("[Interface]\nPrivateKey = the user's own VPN\n")
    assert c._wgquick(root.config, action, True) == 1
    assert own.read_text() == "[Interface]\nPrivateKey = the user's own VPN\n"
    assert not any("wg-quick" in argv or "install" in argv or "rm" in argv for argv in root.ran)
    assert "is not this program's file" in capsys.readouterr().err


GPU = {"compute_type": "gpu"}
JOB = "0d2b8f8b-1111-4222-8333-000000000001"


@pytest.mark.parametrize("listed, user", [(True, "root"), (False, "chutes")])
def test_a_gpu_machine_s_login_is_the_one_the_website_lists(monkeypatch, listed, user):
    asked = []
    monkeypatch.setattr(vms_containers, "read", lambda *args: asked.append(args) or {"container_root": listed})
    assert c._job_login_user(None, GPU, "vms", JOB) == user and asked == [("vms", JOB, "job")]


def test_a_verified_statement_goes_before_the_list(monkeypatch):
    monkeypatch.setattr(vms_containers, "read", lambda *args: pytest.fail("asked"))
    assert c._job_login_user({"container_root": True}, GPU, "vms", JOB) == "root"
    assert c._job_login_user({"container_root": False}, GPU, "vms", JOB) == "chutes"
    # no GPU, no website or no job: nobody is asked
    assert {c._job_login_user(None, *given) for given in (({}, "vms", JOB), (GPU, None, JOB), (GPU, "vms", None))} == {"chutes"}


@pytest.mark.parametrize("error", [
    vms_containers.requests.ConnectionError("gone"), cli_contract.CliError("not_signed_in", "no key"),
])
def test_a_list_that_cannot_be_read_leaves_the_usual_name(monkeypatch, error):
    monkeypatch.setattr(vms_containers, "read", lambda *args: (_ for _ in ()).throw(error))
    assert c._job_login_user(None, GPU, "vms", JOB) == "chutes"
