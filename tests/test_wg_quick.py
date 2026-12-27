"""``--wg-quick`` where AppArmor lets wg-quick read /etc/wireguard only, and the login name on a GPU machine."""

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from chutes import cli_contract
from chutes.entrypoint import confidential as c
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import vms_containers


@pytest.fixture
def root(monkeypatch, tmp_path):
    """What runs as root runs as this user, on folders of the test. wg-quick is made up: it makes and removes the interface."""
    ran, fails, links = [], set(), tmp_path / "net"
    links.mkdir()
    real = subprocess.run

    def run(argv, **options):
        ran.append(argv)
        words = argv[1:] if argv[0] == "sudo" else argv
        if "wg-quick" not in words:
            return real(words, stderr=subprocess.DEVNULL, check=False)
        action, interface = words[-2], links / Path(words[-1]).stem
        if action in fails or (action == "up") == interface.exists():
            return SimpleNamespace(returncode=1)
        interface.touch() if action == "up" else interface.unlink()
        return SimpleNamespace(returncode=0)

    config = tmp_path / "a home" / "chutesovm0.conf"
    config.parent.mkdir()
    config.write_text("[Interface]\nPrivateKey = secret\n")
    given = SimpleNamespace(ran=ran, fails=fails, link=links / "chutesovm0", copy=tmp_path / "etc" / "chutesovm0.conf", config=config,
                            rule=tmp_path / "apparmor-wg-quick")
    monkeypatch.setattr(c, "subprocess", SimpleNamespace(run=run))
    monkeypatch.setattr(c, "INTERFACES", links)
    monkeypatch.setattr(c, "WG_QUICK_FOLDER", given.copy.parent)
    monkeypatch.setattr(c, "WG_QUICK_RULE", given.rule)
    return given


BACKEND = ["env", "WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go", "wg-quick"]


@pytest.mark.parametrize("sudo", [True, False])
def test_elsewhere_the_file_itself_is_used(root, sudo):
    assert c._wgquick(root.config, "up", sudo) == 0
    assert root.ran == [(["sudo", "-E"] if sudo else []) + [*BACKEND, "up", str(root.config)]] and not root.copy.parent.exists()
    assert c.wgquick_name(root.config) == str(root.config) and c.wgquick_down(root.config) == f"sudo wg-quick down '{root.config}'"


@pytest.mark.parametrize("sudo", [["sudo"], []])
def test_with_the_rule_a_copy_lies_where_it_may_read(root, sudo):
    root.rule.write_text("")
    assert c._wgquick(root.config, "up", bool(sudo)) == 0
    assert root.copy.read_text() == f"{c.WG_QUICK_MARK}\n[Interface]\nPrivateKey = secret\n" and root.copy.stat().st_mode & 0o777 == 0o600
    assert root.ran[-1] == [*sudo, *BACKEND, "up", "chutesovm0"] and all((argv[0] == "sudo") is bool(sudo) for argv in root.ran)
    assert c._wgquick(root.config, "down", bool(sudo)) == 0
    assert [*sudo, *BACKEND, "down", "chutesovm0"] in root.ran and not root.copy.exists()
    count = len(root.ran)
    assert c._wgquick(root.config, "down", bool(sudo)) == 1 and len(root.ran) == count + 1  # nothing of it is up
    assert c.wgquick_name(root.config) == "chutesovm0"
    assert c.wgquick_down(root.config) == f"sudo wg-quick down chutesovm0; sudo rm -f {root.copy}"


def test_its_own_file_is_written_anew(root):
    root.rule.write_text("")
    c._wgquick(root.config, "up", True)
    root.link.unlink()  # ended by hand, with the copy left there
    root.config.write_text("[Interface]\nPrivateKey = newer\n")
    assert c._wgquick(root.config, "up", True) == 0 and "newer" in root.copy.read_text()


def test_the_copy_lives_as_long_as_the_interface(root):
    """It has the tunnel's private key. But `down` reads it, so it stays while the interface does."""
    root.rule.write_text("")
    root.fails.add("up")
    assert c._wgquick(root.config, "up", True) == 1 and not root.copy.exists()
    root.fails.clear()
    assert c._wgquick(root.config, "up", True) == 0
    root.fails.add("down")
    assert c._wgquick(root.config, "down", True) == 1 and root.copy.exists()
    root.fails.clear()
    assert c._wgquick(root.config, "down", True) == 0 and not root.copy.exists()


@pytest.mark.parametrize("action", ["up", "down"])
@pytest.mark.parametrize("kind", ["file", "link", "dangling link"])
def test_somebody_else_s_file_is_never_touched(root, action, kind, tmp_path):
    """`vms connect --iface wg0` beside the user's own /etc/wireguard/wg0.conf."""
    root.rule.write_text("")
    root.copy.parent.mkdir()
    own, words = tmp_path / "own.conf", "[Interface]\nPrivateKey = the user's own VPN\n"
    if kind != "dangling link":
        own.write_text(words)
    root.copy.symlink_to(own) if kind != "file" else own.rename(root.copy)
    with pytest.raises(c.TunnelFileTaken, match="was not made by this program, so it stays as it is"):
        c._wgquick(root.config, action, True)
    assert root.copy.is_symlink() is (kind != "file") and (kind == "dangling link" or root.copy.read_text() == words)
    assert own.exists() is (kind == "link") and not any("wg-quick" in argv or "rm" in argv for argv in root.ran)


def test_an_own_vm_s_command_names_the_way_on(root, monkeypatch):
    """Once, and no hint about sudo or wireguard-go: neither is what is missing."""
    root.rule.write_text("")
    root.copy.parent.mkdir()
    root.copy.write_text("theirs\n")
    monkeypatch.setattr(c, "_wg_conf_dir", lambda: root.config.parent)
    monkeypatch.setattr(ovm, "tunnel_config", lambda state, connection: "[Interface]\n")
    with pytest.raises(ovm.OwnerVmRefusal) as error:
        ovm.tunnel_up({}, {})
    assert len(root.ran) == 1  # no interface there: nothing is taken down first
    assert error.value.code == "tunnel_failed" and "connect without --wg-quick, which needs no root" in str(error.value)
    assert "install" not in str(error.value) and "--iface" not in str(error.value) and root.copy.read_text() == "theirs\n"


def test_take_over_ends_nothing_beside_somebody_else_s_file(root, monkeypatch):
    from chutes.entrypoint import owner_vm_shared

    root.rule.write_text("")
    root.copy.parent.mkdir()
    root.copy.write_text("theirs\n")
    ended = []
    monkeypatch.setattr(ovm, "lock_holder", lambda *args: None)
    monkeypatch.setattr(ovm, "wireguard_config_path", lambda: root.config)
    monkeypatch.setattr(owner_vm_shared, "end", ended.append)
    with pytest.raises(ovm.OwnerVmRefusal, match="was not made by this program"):
        ovm.take_over({"vm_id": "vm"}, interface=True)
    assert ended == [] and root.copy.read_text() == "theirs\n"


def test_the_copy_does_not_stay_beside_somebody_else_s_interface(root):
    """An interface of that name was there before, without a copy of ours: the start fails, and nothing of ours is up."""
    root.rule.write_text("")
    root.link.touch()
    assert c._wgquick(root.config, "up", True) == 1 and not root.copy.exists() and root.link.exists()


@pytest.mark.parametrize("there", [True, False])
def test_an_old_interface_is_taken_down_only_if_there_is_one(root, monkeypatch, there):
    monkeypatch.setattr(c, "_wg_conf_dir", lambda: root.config.parent)
    monkeypatch.setattr(ovm, "tunnel_config", lambda state, connection: "[Interface]\n")
    if there:
        root.link.touch()
    ovm.tunnel_up({}, {})
    assert [argv[-2] for argv in root.ran] == (["down", "up"] if there else ["up"])
    monkeypatch.setattr(c, "INTERFACES", root.config.parent / "no such folder")  # macOS: it can't be seen
    assert c.interface_there(root.config)


@pytest.mark.parametrize("found, sudo, words", [
    (None, True, "wg-quick is not installed"), ("/usr/bin/wg-quick", False, "needs root: leave out --no-sudo"),
    ("/usr/bin/wg-quick", True, "the reason is in the lines above"),
])
def test_a_failed_start_names_only_what_it_knows(root, monkeypatch, found, sudo, words):
    """After a wrong password, or a route that is taken, "install wireguard-go" led the wrong way."""
    monkeypatch.setattr(c, "_wg_conf_dir", lambda: root.config.parent)
    monkeypatch.setattr(ovm, "tunnel_config", lambda state, connection: "[Interface]\n")
    monkeypatch.setattr(c.shutil, "which", lambda name, path: found)
    monkeypatch.setattr(c.os, "geteuid", lambda: 1000)
    root.fails.add("up")
    with pytest.raises(ovm.OwnerVmRefusal, match=words) as error:
        ovm.tunnel_up({}, {}, use_sudo=sudo)
    assert "wireguard-go" not in str(error.value)


@pytest.mark.parametrize("action", ["up", "down"])
def test_without_root_nothing_is_tried(root, action, monkeypatch):
    root.rule.write_text("")
    monkeypatch.setattr(c, "subprocess", SimpleNamespace(run=lambda argv, **options: root.ran.append(argv) or SimpleNamespace(returncode=1)))
    assert c._wgquick(root.config, action, True) == 1 and len(root.ran) == 1  # a wrong password: asked once, not three times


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
