"""``--wg-quick`` where AppArmor lets wg-quick read /etc/wireguard only, and the login name on a GPU machine."""

import os
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from chutes import cli_contract
from chutes.entrypoint import confidential as c
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import vms_containers


OURS = "[Interface]\nPrivateKey = secret\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = theirs\n"
VPN = "[Interface]\nPrivateKey = the user's own VPN\n"
OWN_VPN = "is up already, and its key is not of a tunnel that this program knows, so it stays as it is"
OWN_FILE = "was not made by this program, so it stays as it is"


@pytest.fixture
def root(monkeypatch, tmp_path):
    """What runs as root runs as this user, on folders of the test. wg-quick and wg are made up: an interface is a file with
    its public key in it, and the public key of KEY is pub-KEY."""
    ran, fails, links = [], set(), tmp_path / "net"
    links.mkdir()
    real = subprocess.run
    config = tmp_path / "a home" / "wg0.conf"
    config.parent.mkdir()
    folders = tuple(tmp_path / name for name in ("etc", "local", "brew"))
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "wg").write_text(f"""#!/bin/sh
if [ "$1" = pubkey ]; then read -r key; echo "pub-$key"; else cat "{links}/$2"; fi
""")
    (tools / "wg").chmod(0o755)
    given = SimpleNamespace(ran=ran, tools=tools, fails=fails, link=links / "wg0", copy=folders[0] / "wg0.conf", folders=folders, config=config,
                            rule=tmp_path / "apparmor-wg-quick", password=True)

    def run(argv, **options):
        ran.append(argv)
        words = argv[1:] if argv[0] == "sudo" else argv
        if argv[0] == "sudo" and not given.password:
            return SimpleNamespace(returncode=1)
        if words[0] in fails:
            return SimpleNamespace(returncode=1)
        if "wg-quick" not in words:
            return real(words, stderr=subprocess.DEVNULL, check=False, env={"PATH": f"{tools}:/usr/bin:/bin"})
        action, named = words[-2], words[-1]
        file, link = Path(named) if "/" in named else folders[0] / f"{named}.conf", links / Path(named).stem
        if action in fails or (action == "up") == link.exists() or not file.exists():
            return SimpleNamespace(returncode=1)
        private = next(line.partition(" = ")[2] for line in file.read_text().splitlines() if line.startswith("PrivateKey"))
        link.write_text(f"pub-{private}\n") if action == "up" else link.unlink()
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(c, "subprocess", SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError))
    monkeypatch.setattr(c, "_wg_pubkey", lambda private: f"pub-{private}")
    monkeypatch.setattr(c, "INTERFACES", links)
    monkeypatch.setattr(c, "WG_QUICK_FOLDERS", folders)
    monkeypatch.setattr(c, "WG_QUICK_RULE", given.rule)
    monkeypatch.setattr(c.shutil, "which", lambda name, path=None: "/usr/bin/wg-quick")
    return given


@pytest.fixture(params=["any system", "with AppArmor's rule"])
def both(request, root):
    if request.param != "any system":
        root.rule.write_text("")
    return root


def quick(root):
    """What wg-quick was asked for."""
    return [argv[-2] for argv in root.ran if "wg-quick" in argv]


def up(root):
    c.interface_start(root.config, OURS, True)
    root.ran.clear()


BACKEND = ["env", "WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go", "wg-quick"]


@pytest.mark.parametrize("sudo", [["sudo", "-E"], []])
def test_elsewhere_the_file_itself_is_used(root, sudo, monkeypatch):
    monkeypatch.setattr(c.os, "geteuid", lambda: 0)
    c.interface_start(root.config, OURS, bool(sudo))
    assert root.ran[-1] == [*sudo, *BACKEND, "up", str(root.config)] and not root.folders[0].exists()
    assert root.config.read_text() == OURS and root.config.stat().st_mode & 0o777 == 0o600
    assert c.wgquick_name(root.config) == str(root.config)


@pytest.mark.parametrize("sudo", [["sudo"], []])
def test_with_the_rule_a_copy_lies_where_it_may_read(root, sudo, monkeypatch):
    monkeypatch.setattr(c.os, "geteuid", lambda: 0)
    root.rule.write_text("")
    c.interface_start(root.config, OURS, bool(sudo))
    assert root.copy.read_text() == f"{c.WG_QUICK_MARK}\n{OURS}" and root.copy.stat().st_mode & 0o777 == 0o600
    assert root.ran[-1] == [*sudo, *BACKEND, "up", "wg0"] and all((argv[0] == "sudo") is bool(sudo) for argv in root.ran)
    assert c._wgquick(root.config, "down", bool(sudo)) == 0 and not root.copy.exists() and not root.link.exists()
    assert c.wgquick_name(root.config) == "wg0"


def test_an_interface_of_ours_is_replaced(both):
    up(both)
    c.interface_start(both.config, OURS.replace("secret", "newer"), True)
    assert quick(both) == ["down", "up"] and "newer" in both.config.read_text() and both.link.exists()
    if both.rule.exists():
        assert "newer" in both.copy.read_text()
        both.copy.unlink()  # somebody has cleaned up there meanwhile
        c.interface_start(both.config, OURS, True)
        assert both.link.exists() and both.copy.exists()


def test_a_copy_left_from_a_down_by_hand_is_written_anew(root):
    root.rule.write_text("")
    up(root)
    root.link.unlink()
    c.interface_start(root.config, OURS.replace("secret", "newer"), True)
    assert quick(root) == ["up"] and "newer" in root.copy.read_text()


@pytest.mark.parametrize("before", ["nothing", "an old file of ours", "a file that isn't one"])
@pytest.mark.parametrize("theirs", ["WireGuard's", "another kind"])
def test_the_user_s_own_vpn_is_never_taken_down(both, before, theirs):
    """`vms connect --wg-quick --iface wg0`, and wg0 is the user's VPN. An old tunnel file of ours doesn't make it ours, nor
    does an address that both happen to have: its key does."""
    if before != "nothing":
        both.config.write_text(OURS if before == "an old file of ours" else "x")
        if both.rule.exists():
            both.copy.parent.mkdir()
            both.copy.write_text(f"{c.WG_QUICK_MARK}\n{OURS}")
    kept = [path.read_text() if path.exists() else None for path in (both.config, both.copy)]
    both.link.write_text("pub-theirs\n" if theirs == "WireGuard's" else "")
    for attempt in (lambda: c.interface_start(both.config, "new", True), lambda: c.wgquick_look(both.config, True), lambda: c.interface_stop(both.config, True)):
        with pytest.raises(c.TunnelNameTaken, match=f"interface named wg0 {OWN_VPN}. Only if it is an old tunnel of this program: sudo ip link delete wg0"):
            attempt()
    assert len(both.ran) == 3 and quick(both) == [] and both.link.read_text() == ("pub-theirs\n" if theirs == "WireGuard's" else "")
    assert [path.read_text() if path.exists() else None for path in (both.config, both.copy)] == kept


def test_our_own_interface_is_ours_without_its_file(root):
    """`vms vm delete` removes the tunnel file while the interface stays; or it was written anew. Where a copy lies, that proves it."""
    root.rule.write_text("")
    for later in (None, OURS.replace("secret", "newer").replace("10.66.0.2", "10.66.0.9")):
        up(root)
        root.config.unlink() if later is None else root.config.write_text(later)
        c.interface_start(root.config, OURS.replace("secret", "next"), True)
        assert quick(root) == ["down", "up"] and root.link.read_text() == "pub-next\n" and "next" in root.copy.read_text()
        assert c.interface_stop(root.config, True) == 0 and not root.link.exists() and not root.copy.exists()
    # The rule has gone since, with the computer's AppArmor: the copy still proves it, and ends it.
    up(root)
    root.config.unlink()
    root.rule.unlink()
    c.interface_start(root.config, OURS.replace("secret", "last"), True)
    assert quick(root) == ["down", "up"] and root.link.read_text() == "pub-last\n"


def test_without_any_proof_it_is_not_ended_and_the_way_on_is_named(root):
    up(root)
    root.config.unlink()
    with pytest.raises(c.TunnelNameTaken, match="Only if it is an old tunnel of this program: sudo ip link delete wg0"):
        c.interface_start(root.config, OURS, True)
    assert root.link.exists() and not root.config.exists()


def test_nothing_is_written_when_the_old_one_does_not_end(both):
    """Otherwise its file would be another tunnel's, and the interface a stranger for good."""
    up(both)
    both.fails.add("down")
    with pytest.raises(RuntimeError, match="did not end, so nothing was changed"):
        c.interface_start(both.config, OURS.replace("secret", "newer"), True)
    assert both.config.read_text() == OURS and both.link.read_text() == "pub-secret\n"
    both.fails.clear()
    c.interface_start(both.config, OURS.replace("secret", "newer"), True)
    assert both.link.read_text() == "pub-newer\n"


@pytest.mark.parametrize("where", [0, 1, 2])
@pytest.mark.parametrize("kind", ["file", "link", "dangling link", "folder"])
def test_the_user_s_own_file_is_never_touched(both, where, kind, tmp_path):
    """Their VPN isn't up now, but its name is taken: with ours up, their `wg-quick up wg0` would fail."""
    place, own = both.folders[where] / "wg0.conf", tmp_path / "own.conf"
    place.parent.mkdir()
    if kind == "folder":
        place.mkdir()
    else:
        if kind != "dangling link":
            own.write_text(VPN)
        place.symlink_to(own) if kind != "file" else own.rename(place)
    with pytest.raises(c.TunnelNameTaken, match=f"{place} is there already and {OWN_FILE}"):
        c.interface_start(both.config, OURS, True)
    assert place.is_symlink() is ("link" in kind) and (kind in ("dangling link", "folder") or place.read_text() == VPN)
    assert own.exists() is (kind == "link") and quick(both) == [] and not both.config.exists() and not both.link.exists()


def test_a_file_that_comes_in_between_is_not_overwritten(root, monkeypatch):
    root.rule.write_text("")
    monkeypatch.setattr(c, "wgquick_look", lambda *args: False)
    root.copy.parent.mkdir()
    root.copy.write_text(VPN)
    with pytest.raises(c.TunnelNameTaken, match=OWN_FILE):
        c.interface_start(root.config, OURS, True)
    assert root.copy.read_text() == VPN and quick(root) == []


def test_the_copy_lives_as_long_as_the_interface(root):
    """It has the tunnel's private key. But `down` reads it, so it stays while the interface does."""
    root.rule.write_text("")
    root.fails.add("up")
    with pytest.raises(RuntimeError, match="did not start: the reason is in the lines above"):
        c.interface_start(root.config, OURS, True)
    assert not root.copy.exists()
    root.fails.clear()
    up(root)
    root.fails.add("down")
    assert c._wgquick(root.config, "down", True) == 1 and root.copy.exists()
    root.fails.clear()
    assert c._wgquick(root.config, "down", True) == 0 and not root.copy.exists()


def test_a_copy_that_can_t_be_removed_is_named(root, capsys):
    root.rule.write_text("")
    up(root)
    root.fails.add("rm")
    c._wgquick(root.config, "down", True)
    said = "".join(capsys.readouterr().err.split())
    assert root.copy.exists() and f"stillthere.Removeit:sudorm-f{''.join(str(root.copy).split())}" in said


@pytest.mark.parametrize("missing, words", [
    ("the password", "needs root, and sudo refused"), ("wg-quick", "wg-quick is not installed"), ("sudo", "needs root: leave out --no-sudo"),
])
def test_a_start_that_can_t_succeed_changes_nothing(both, monkeypatch, missing, words):
    from chutes.entrypoint import owner_vm_shared

    both.password = missing != "the password"
    if missing == "wg-quick":
        monkeypatch.setattr(c.shutil, "which", lambda name, path: None)
    monkeypatch.setattr(c.os, "geteuid", lambda: 1000)
    sudo, ended = missing != "sudo", []
    with pytest.raises(RuntimeError, match=words) as error:
        c.interface_start(both.config, OURS, sudo)
    assert "wireguard-go" not in str(error.value) and not both.config.exists() and len(both.ran) == (missing == "the password")
    # --take-over: the open connection only ends when the new one can start.
    monkeypatch.setattr(ovm, "lock_holder", lambda *args: None)
    monkeypatch.setattr(ovm, "wireguard_config_path", lambda: both.config)
    monkeypatch.setattr(owner_vm_shared, "end", ended.append)
    monkeypatch.setattr(ovm, "other_tunnel", lambda *args: None)
    monkeypatch.setattr(ovm, "processes", lambda: [])
    monkeypatch.setattr(ovm, "vm_tunnels", lambda vm_id: [])
    with pytest.raises(ovm.OwnerVmRefusal, match=words) as error:
        ovm.take_over({"vm_id": "vm"}, interface=True, use_sudo=sudo)
    assert error.value.code == "tunnel_failed" and "Without --wg-quick, vms vm connect needs neither root" in str(error.value) and ended == []
    if missing == "the password":
        both.password = True
        both.link.write_text("pub-theirs\n")
        with pytest.raises(ovm.OwnerVmRefusal, match=OWN_VPN):
            ovm.take_over({"vm_id": "vm"}, interface=True)
        assert ended == []
        both.link.unlink()
        ovm.take_over({"vm_id": "vm"}, interface=True)
        assert len(ended) == 1


def test_an_own_vm_s_command_says_it_once(root, monkeypatch):
    monkeypatch.setattr(c, "_wg_conf_dir", lambda: root.config.parent)
    monkeypatch.setattr(ovm, "WG_IFACE", "wg0")
    monkeypatch.setattr(ovm, "tunnel_config", lambda state, connection: OURS)
    assert ovm.tunnel_up({}, {}) == root.config and root.link.exists()
    root.link.write_text("pub-theirs\n")
    with pytest.raises(ovm.OwnerVmRefusal, match=OWN_VPN) as error:
        ovm.tunnel_up({}, {})
    assert error.value.code == "tunnel_failed" and "--iface" not in str(error.value) and root.link.read_text() == "pub-theirs\n"


def test_the_command_s_down(both, monkeypatch):
    """`vms connect --iface wg0 --down`: the user's own VPN, ours, and none, with a copy left there by a restart of the computer."""
    from typer.testing import CliRunner

    from chutes.cli import app

    def down():
        outcome = CliRunner().invoke(app, ["connect", "--iface", "wg0", "--down"])
        return outcome.exit_code, outcome.output

    monkeypatch.setattr(c, "_wg_conf_dir", lambda: both.config.parent)
    up(both)
    both.link.write_text("pub-theirs\n")
    code, said = down()
    assert code != 0 and "so it stays as it is" in " ".join(said.split()) and both.link.read_text() == "pub-theirs\n" and quick(both) == []
    both.link.write_text("pub-secret\n")
    assert down()[0] == 0 and not both.link.exists() and not both.copy.exists()
    up(both)
    both.link.unlink()
    assert down() == (0, "No tunnel wg0 was up.\n") and not both.copy.exists() and quick(both) == []
    up(both)
    both.fails.add("down")
    assert down()[0] == 1 and both.link.exists()
    both.fails.clear()
    both.config.unlink()
    code, said = down()
    if both.rule.exists():
        assert code == 0 and not both.link.exists() and not both.copy.exists()
    else:
        assert code != 0 and "Only if it is an old tunnel of this program" in " ".join(said.split()) and both.link.exists()
        both.link.unlink()
    both.ran.clear()
    code, said = down()
    if both.rule.exists():  # a copy may lie where only root can look
        assert (code, said) == (0, "No tunnel wg0 was up.\n")
    monkeypatch.setattr(c.shutil, "which", lambda name, path=None: None)
    both.ran.clear()
    code, said = down()
    assert code == 0 and "no tunnel config" in said and both.ran == []  # nothing there: no password for it


@pytest.mark.parametrize("ending", ["its interface ends", "none was up any more", "another VM has the file by then", "a state can't be read"])
def test_a_deleted_vm_s_tunnel_file_goes_with_its_interface(both, monkeypatch, tmp_path, ending):
    """`vms vm delete` with the interface up: without the rule, the file is the only proof that it is ours. So it stays until
    `--down`, the command that delete names, and then no key of a deleted VM is left."""
    from typer.testing import CliRunner

    from chutes.cli import app
    from chutes.entrypoint import owner_vm_shared, owner_vm_state as st

    states = tmp_path / "states"
    states.mkdir()
    monkeypatch.setattr(ovm, "WG_IFACE", "wg0")
    monkeypatch.setattr(ovm, "wireguard_config_path", lambda: both.config)
    monkeypatch.setattr(c, "_wg_conf_dir", lambda: both.config.parent)
    monkeypatch.setattr(st, "state_dir", lambda: states)
    monkeypatch.setattr(owner_vm_shared, "end", lambda state: None)
    monkeypatch.setattr(c, "interface_addresses", lambda name: {"10.66.0.2"} if both.link.exists() else None)
    monkeypatch.setattr(st, "load", lambda vm_id: {"keys": {"wireguard_private_key": vm_id}} if vm_id != "broken" else (_ for _ in ()).throw(st.StateError("state_invalid", "x")))
    monkeypatch.setattr(st, "delete", lambda vm_id: None)
    monkeypatch.setattr(st, "state_path", lambda vm_id: states / f"{vm_id}.json")
    vm = {"vm_id": "0d2b8f8b-1111-4222-8333-000000000001", "keys": {"wireguard_private_key": "secret"}}
    (states / "other.json").write_text("")
    up(both)
    assert both.config not in ovm.forget(vm) and both.config.exists()
    if ending == "none was up any more":
        both.link.unlink()
    elif ending != "its interface ends":
        (states / ("secret.json" if "another" in ending else "broken.json")).write_text("")
    outcome = CliRunner().invoke(app, ["connect", "--iface", "wg0", "--down"])
    assert outcome.exit_code == 0, outcome.output
    assert not both.link.exists() and not both.copy.exists()
    assert both.config.exists() is (ending in ("another VM has the file by then", "a state can't be read"))
    # With the interface down, delete removes the file itself.
    both.config.touch(mode=0o600)
    both.config.write_text(OURS)
    assert both.config in ovm.forget(vm) and not both.config.exists()


def test_what_every_user_can_see_of_an_interface(monkeypatch, tmp_path):
    assert c.interface_addresses("lo") == {"127.0.0.1"} or not Path("/sys/class/net/lo").exists()
    assert c.interface_addresses("no-such-if") is None
    monkeypatch.setattr(c, "INTERFACES", tmp_path / "none")  # macOS
    monkeypatch.setattr(c, "MAC_NAMES", tmp_path)
    monkeypatch.setattr(c, "subprocess", SimpleNamespace(
        run=lambda *args, **options: SimpleNamespace(stdout="utun4: flags\n\tinet 10.66.0.2 --> 10.66.0.2 netmask 0xffffffff\nen0: x\n\tinet 192.168.1.5 netmask\n"),
        SubprocessError=subprocess.SubprocessError))
    assert c.interface_addresses("wg0") is None
    for name in ("wg0.name", "utun4.sock"):
        (tmp_path / name).write_text("")
        os.utime(tmp_path / name, (1000, 1000))
    assert c.interface_addresses("wg0") == {"10.66.0.2", "192.168.1.5"}
    os.utime(tmp_path / "utun4.sock", (1060, 1060))  # after a crash: another program's by now
    assert c.interface_addresses("wg0") is None


@pytest.mark.parametrize("name, apart, key, code", [
    ("utun4", 0, "pub-secret", 7), ("utun4", 0, "pub-theirs", 30), ("utun4", 1, "pub-secret", 7),
    ("utun4", 60, "pub-theirs", 0),  # after a crash the name stays, and utun4 is somebody else's by now
    ("utun9", 0, "pub-secret", 0), (None, 0, "pub-secret", 0),
])
def test_on_macos_the_interface_is_found_as_wg_quick_finds_it(root, name, apart, key, code):
    names = Path(tempfile.mkdtemp(prefix="wg-", dir="/tmp"))  # a socket's path has to be short
    (root.tools / "wg").write_text(f"#!/bin/sh\n[ \"$2\" = utun4 ] && echo {key}\n")
    (root.tools / "stat").write_text("#!/bin/sh\nexec /usr/bin/stat -c %Y \"$3\"\n")  # macOS's stat -f %m FILE
    (root.tools / "stat").chmod(0o755)
    try:
        with socket.socket(socket.AF_UNIX) as listening:
            listening.bind(str(names / "utun4.sock"))
            if name:
                (names / "wg0.name").write_text(name + "\n")
                now = (names / "utun4.sock").stat().st_mtime
                os.utime(names / "wg0.name", (now - apart, now - apart))
            words = ["sh", "-c", c.WG_QUICK_LOOK, "sh", "wg0", "pub-secret", c.WG_QUICK_MARK, str(names / "no such folder"), str(names), str(root.copy)]
            assert subprocess.run(words, env={"PATH": f"{root.tools}:/usr/bin:/bin"}, check=False).returncode == code
    finally:
        shutil.rmtree(names)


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
